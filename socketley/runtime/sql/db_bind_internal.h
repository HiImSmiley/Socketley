#pragma once
// The binder's working parts, shared by db_bind.cpp (statements, FROM, clauses) and db_bind_expr.cpp (expressions).
#include <set>
#include <string>
#include <vector>

#include "db_bind.h"

namespace socketley::sql::db::detail
{

// Where an expression stands, for what it may hold (aggregates, windows, DEFAULT, sublinks) and for the messages.
enum class place : uint8_t { target, where, join_on, group_by, having, order_by, limit, values, set, returning,
                             conflict, function_args, check, column_default, index_expression, index_predicate,
                             generated, copy_where, partition_expression };

const char* place_name(place p);
// A catalog expression's place (CHECK, DEFAULT, an index's, a generation's, COPY's WHERE), its name in the singular.
const char* catalog_place(place p);

// One name the FROM clause makes visible: a range entry reachable by its alias and/or by its columns unqualified.
struct visible
{
    uint16_t rte;
    bool by_alias{true};       // `alias.col` reaches it
    bool by_columns{true};     // `col` alone reaches its columns
};

// A query being bound and the queries around it, for correlated references.
// A copy of a bound expression with its columns `up` levels further out; null for one holding a sub-select, a window
// or, unless `aggregates`, an aggregate (the planner's copies match aggregates by their shape).
bound::expr_ptr clone_shifted(const bound::expr& e, uint16_t up, bool aggregates = false);

struct scope
{
    query* q{nullptr};
    scope* outer{nullptr};
    std::vector<visible> names;
    const std::vector<cte_entry>* ctes{nullptr};   // this level's WITH, searched outward with the scopes
    const scope* cte_up{nullptr};   // where a WITH name is looked for next when that is not `outer` (FROM, UNION)
    // Where the sublink being bound inside this level stands, the place an outer aggregate of it takes here.
    place at{place::target};
    bool in_from{false};   // the sub-select being bound is a LATERAL item of this level's FROM
};

class binder
{
public:
    binder(const bind_context& cx, bind_error& err) : m_cx(cx), m_err(err), m_calling(cx.calling) {}
    // A definition the catalog keeps (a view's query, a DEFAULT, a CHECK): Postgres records what its constants name,
    // and refuses the regrole and regdatabase ones, whose objects are the cluster's.
    bool stored{false};

    // ── statements (db_bind.cpp) ─────────────────────────────────────────────
    bool select(const ast::select_stmt& s, scope* outer, std::unique_ptr<query>& out, const scope* cte_up = nullptr);
    // A change; `cte_up` is the level whose WITH it is part of, where it looks for the names of WITH queries.
    // The target of INSERT ('i'), UPDATE ('u') or DELETE ('d') as range entry 0 of q: a table, or an automatically
    // updatable view over one with its WHERE in `qual` (Postgres' rewriteTargetView).
    bool dml_target(const ast::qname& n, char verb, query& q, bound::expr_ptr& qual);
    bool view_target(const std::shared_ptr<const relation_desc>& v, query& q, bound::expr_ptr& qual, int depth,
                     bool cascaded = false);
    // The table column a target view's column is, or null after failing as Postgres does for one that is not.
    const column_desc* view_column(const range_entry& e, const std::string& name, char verb, ast::loc_t loc);
    bool insert(const ast::insert_statement& s, std::unique_ptr<query>& out, const scope* cte_up = nullptr);
    bool update(const ast::update_statement& s, std::unique_ptr<query>& out, const scope* cte_up = nullptr);
    bool remove(const ast::delete_statement& s, std::unique_ptr<query>& out, const scope* cte_up = nullptr);
    // WITH's queries into `q.ctes`, each seeing those before it; a change among them only at the statement's top.
    bool with_clause(const ast::with_clause& w, scope& sc, query& q, bool top);
    // A recursive query's SEARCH and CYCLE clauses written into it as rewriteSearchAndCycle does: `out` is the query
    // with its added columns, `names` the columns the query has without them.
    bool search_cycle(const ast::cte& c, const std::vector<std::string>& names, const ast::cte*& out);
    // SET's assignments over the target (range entry 0 of `sc`), as UPDATE and ON CONFLICT DO UPDATE take them.
    bool set_list(const std::vector<ast::set_clause>& set, const relation_desc& r, const std::string& refname, scope& sc,
                  std::vector<std::pair<uint16_t, bound::expr_ptr>>& out);
    // Column `k` of `n` that (a, b) = (SELECT ...) assigns.
    bool multi_set_value(const ast::sublink_expr& s, size_t k, size_t n, scope& sc, bound::expr_ptr& out);
    bool check_rights(const query& q);
    bool check_rights(const query& q, const principal& p);
    bool group_or_order_item(const ast::expr& e, query& q, scope& sc, place p, uint16_t& out, bool sql99 = false);
    // The grouping sets one GROUP BY item stands for, each a list of targets.
    // `f` bound again `level` levels out, where it is computed: the twin kept by that level's query, its id.
    bool outer_call(const ast::func_call& f, scope& sc, uint16_t level, bound::expr_ptr& twin, uint16_t& id);
    bool grouping_sets_of(const ast::grouping& g, query& q, scope& sc, std::vector<std::vector<uint16_t>>& out);
    bool returning(const ast::returning_list& rl, query& q, scope& sc);

    // ── expressions (db_bind_expr.cpp) ───────────────────────────────────────
    bool expr(const ast::expr& e, scope& sc, place p, bound::expr_ptr& out);
    // `e` made `to` by an implicit, assignment or explicit cast; an unknown constant or parameter takes the type.
    bool coerce(bound::expr_ptr& e, type_ref to, cast_context ctx, ast::loc_t loc);
    // A value made the type of the column it is stored in, with Postgres' message when it cannot be.
    bool assign(bound::expr_ptr& v, const column_desc& col, ast::loc_t loc);
    // One type the expressions can all become (Postgres' select_common_type), and them made it.
    bool unify(std::vector<bound::expr*> es, std::vector<bound::expr_ptr*> slots, type_ref& out, const char* what,
               ast::loc_t loc);
    bool boolean(bound::expr_ptr& e, const char* what, ast::loc_t loc);
    // A jsonb subscript made the text of its path step: an integer's digits or a text; `is_int` for the first kind.
    bool jsonb_key(const ast::expr& x, scope& sc, place p, bound::expr_ptr& out, bool& is_int);
    // A call of the built-in function `name` over `args` as they are typed.
    bool call_of(std::string_view name, std::vector<bound::expr_ptr> args, ast::loc_t loc, bound::expr_ptr& out);
    bool my_auto_increment(bound::expr_ptr& e, const column_desc& col, ast::loc_t loc, bool raise_only = false);
    // What a string constant becomes without a type to take: text, or a MySQL session's _ci connection collation.
    type_ref literal_text() const { return {m_cx.ci_literals ? types::text_ai_ci : types::text, -1}; }
    // A regclass literal's relation name made its OID's digits; false with 42P01.
    bool regclass_oid(std::string& text, ast::loc_t loc);
    // An array literal of a reg type with each element made its OID; other arrays as they are.
    bool reg_array(std::string& text, type_oid element, ast::loc_t loc);
    // A type's name as regtype, made its OID as Postgres' regtypein makes it; 42704 for a name that is no type.
    bool regtype_oid(std::string& text, ast::loc_t loc);
    // regprocin and regprocedurein: a function's name, or its signature, made its OID.
    bool regproc_oid(std::string& text, bool signature, ast::loc_t loc);
    // A record column of a subquery: the fields of the ROW(...) or set-returning call that makes it.
    bool record_fields(const bound::column& c, const scope& sc, std::vector<std::pair<std::string, type_ref>>& out);
    // The fields of a record-valued expression: a row it built, a subquery's record column, a named composite type's;
    // false where they are not known while binding.
    bool fields_of(const bound::expr& b, const scope& sc, std::vector<std::pair<std::string, type_ref>>& out);
    // The fields of a named composite type, as the catalog has them now.
    bool composite_fields(type_oid t, std::vector<std::pair<std::string, type_ref>>& out);
    // (b).name: the field's expression, or 42703 as Postgres words it for b's type.
    bool select_field(bound::expr_ptr b, const std::string& name, scope& sc, ast::loc_t loc, bound::expr_ptr& out);
    // A row (bound::list of kind row) as a value of composite type `to`: its fields coerced to the type's, by place.
    bool row_to_composite(bound::expr_ptr& e, type_ref to, cast_context ctx, ast::loc_t loc);
    // SET c.f.g = v: `base` (c, or what an earlier assignment to c made) rebuilt as a row of type `t` with the field
    // path[i] replaced, its own fields replaced deeper down the path.
    bool assign_field(bound::expr_ptr base, type_ref t, const std::vector<std::string>& path, size_t i,
                      bound::expr_ptr v, const std::string& column, ast::loc_t loc, bound::expr_ptr& out);
    // regnamespacein: a schema's name made its OID; 3F000 for one there is not.
    bool regnamespace_oid(std::string& text, ast::loc_t loc);
    // regrolein and regdatabasein: a role's or a database's name made its OID; 42704 or 3D000 for one there is not.
    bool reg_global_oid(type_oid t, std::string& text, ast::loc_t loc);
    // 42883 or 42725 for a call no routine of its name takes, with Postgres 19's DETAIL and HINT for why.
    bool routine_miss(const ast::func_call& f, std::string message, size_t nargs, bool proc, bool not_unique);
    void note_param(const bound::expr& e);
    // A domain's name is its base type here; `domain`, when given, is set to the domain's OID (0 for none).
    // `array_domain`, when given, is set to the domain of an array of one (d[]), which `domain` leaves at 0.
    bool type_of_name(const ast::type_name& t, type_ref& out, oid* domain = nullptr, oid* array_domain = nullptr);
    bool m_shell_types{false};   // a shell type names a type (CREATE FUNCTION's arguments and result)
    // Whether a value of type `t` declared as domain `d` is the domain's array, each element of it the domain's.
    bool of_elements(oid d, type_ref t) const;
    // `e` held to domain `d`'s constraints (each element's with `elements`), as Postgres' CoerceToDomain; a domain
    // without any leaves it as it is.
    bool domain_cast(bound::expr_ptr& e, oid d, bool elements, ast::loc_t loc, uint32_t position = 0);
    // The domain (or array of one) `b`, bound from `a` in `q`, is declared as -- a cast, a column, a parameter -- or 0.
    oid declared_domain(const ast::expr* a, const bound::expr& b, const query* q);
    // json_populate_record's: the domain rules its result reaches, into the call.
    bool populate_domains(const ast::expr* arg, bound::call& c, scope& sc, ast::loc_t loc);
    // The rules of `top` and of every domain a value of `t` holds in its fields, theirs and their arrays' elements.
    bool reachable_domains(oid top, type_ref t, std::vector<std::shared_ptr<const bound::domain_rule>>& out,
                           ast::loc_t loc);
    // `e` of a composite type held to the domains of its fields, where it has any.
    bool check_field_domains(bound::expr_ptr& e, ast::loc_t loc, uint32_t position = 0);
    // The ordering function of a type, for ORDER BY, DISTINCT and merge joins ("<" by default, `op` with USING).
    const func_info* ordering(type_oid t, std::string_view op, ast::loc_t loc);
    const func_info* equality(type_oid t, ast::loc_t loc);
    // The name an output column takes from its expression, as Postgres' FigureColname.
    static std::string column_name(const ast::expr& e);

    bool fail(std::string_view sqlstate, std::string message, ast::loc_t loc, std::string hint = {});
    bool fail_detail(std::string_view sqlstate, std::string message, ast::loc_t loc, std::string detail,
                     std::string hint = {});
    const bind_context& cx() const { return m_cx; }
    int view_depth{0};                       // inside a view's query, whose names its owner's rights cover

    // ── row security (db_bind.cpp) ───────────────────────────────────────────
    // Whom policies judge here: the statement's role, or the owner of the innermost view being expanded.
    principal policy_principal(const std::string* owner = nullptr) const;
    // The USING of `r`'s policies for `cmd` ('r', 'a', 'w', 'd') that take `p` into `out`: the permissive ones ORed,
    // then each restrictive one; false alone where no permissive one does (default deny).
    bool policy_quals(query& q, uint16_t rte, const relation_desc& r, char cmd, const principal& p, bool for_check,
                      std::vector<std::pair<std::string, bound::expr_ptr>>& out);
    // A policy's expression bound over range entry `rte` of `q`, which stands for its table by the table's own names.
    bool policy_expr(query& q, uint16_t rte, const relation_desc& r, const std::string& sql, bound::expr_ptr& out);
    // A relation of FROM: its SELECT policies (with `lock`, its UPDATE ones before them) as the entry's quals.
    bool from_security(query& q, uint16_t rte, bool lock);
    // The target of INSERT, UPDATE or DELETE: its command's quals and checks, and SELECT's where it is read.
    bool target_security(query& q);
    std::vector<std::string> m_view_owners;   // the owners of the views being expanded, innermost last
    std::vector<oid> m_policy_stack;          // the relations whose policies are being bound

private:
    bool column_ref(const ast::column_ref& c, scope& sc, place p, bound::expr_ptr& out);
    bool func(const ast::func_call& f, scope& sc, place p, bound::expr_ptr& out);
    // 42P01 for a table name nothing in sight is called, with Postgres' hint or detail where one fits.
    bool missing_rte(scope& sc, const std::string& rel, ast::loc_t loc);
    // `name`'s whole row as a record, the innermost range entry by that alias; false where none has it.
    bool whole_row(scope& sc, const std::string& name, ast::loc_t loc, bound::expr_ptr& out);
    // A PL/pgSQL variable, field (rec non-empty) or whole record (`name` a record) of cx.frame; false where none.
    bool frame_ref(const std::string& rec, const std::string& name, ast::loc_t loc, bound::expr_ptr& out);
    // `args` put in the order pg_proc's names give them, defaults for the parameters skipped; 42883 for none that fits.
    bool named_args(const ast::func_call& f, std::vector<bound::expr_ptr>& args);
    bool op(std::string_view name, bound::expr_ptr left, bound::expr_ptr right, ast::loc_t loc, bound::expr_ptr& out);
    // An operator CREATE OPERATOR made, bound as a call of its function where it fits the operands better than a
    // built-in one; `used` false leaves the operator to op().
    bool user_operator(const ast::op_expr& o, const bound::expr* l, const bound::expr& r, scope& sc, place p,
                       bool& used, bound::expr_ptr& out);
    // A cast CREATE CAST made, applied to `e`.
    bool user_cast(bound::expr_ptr& e, const cast_desc& c, type_ref to, ast::loc_t loc);
    // A catalog routine or a built-in function by its OID, as SQL that calls it; empty for none.
    std::string function_sql(oid function) const;
    // `text`, a SELECT of one expression, parsed and bound in `sc`; the statement kept while the query lives.
    bool bind_rewritten(const std::string& text, scope& sc, place p, ast::loc_t loc, bound::expr_ptr& out);
    // MySQL's /, DIV and %: exact operands as DECIMAL with div_precision_increment, a float as DOUBLE, NULL for a zero
    // divisor (1365 in a statement that writes).
    bool my_divide(std::string_view name, bound::expr_ptr left, bound::expr_ptr right, ast::loc_t loc,
                   bound::expr_ptr& out);
    // Two row constructors of one length compared, as Postgres' make_row_comparison_op: = and <> pair by pair, the
    // ordering operators left to right up to the first pair that differs.
    bool row_compare(std::string_view name, const ast::list_expr& a, const ast::list_expr& b, scope& sc, place p,
                     ast::loc_t loc, bound::expr_ptr& out);
    bool sublink(const ast::sublink_expr& s, scope& sc, place p, bound::expr_ptr& out);
    // A call of `fn` in LANGUAGE sql or plpgsql as a sub-select of `sc`: its frame `(VALUES (args)) AS fn(params)`,
    // under it a SQL function's body or a PL/pgSQL one's run (db_plan's routine node); `args_sql` are the parameters'
    // values as SQL cast to `types`.
    bool routine_call(const function_desc& fn, type_ref result, const std::vector<std::string>& args_sql,
                      const std::vector<type_ref>& types, scope& sc, place p, ast::loc_t loc, bound::expr_ptr& out);
    // The column `name` of `rte` in `q` as an expression; a join's merged column made from its sides.
    bound::expr_ptr column_of(const query& q, uint16_t rte, uint16_t attno, uint16_t levels_up, ast::loc_t loc);
    // A column of a range entry as the query sees it: through a target view, that column's expression over the row.
    bound::expr_ptr visible_column(query& q, uint16_t rte, uint16_t attno, uint16_t levels_up, ast::loc_t loc);
    const std::vector<std::string>& visible_names(const range_entry& r) const
    {
        return r.through_view ? r.view_names : r.names;
    }

    const bind_context& m_cx;
    bind_error& m_err;
    routine_pick* m_calling;   // CALL's pick, taken by the outermost call

public:
    // The statement's parameters' types as given or inferred, shared by every query level.
    std::vector<type_ref> m_params;
    // The OVER clauses of the query being bound, which select() turns into its window clauses.
    std::vector<const ast::window_def*> m_pending_windows;
    // The WITH RECURSIVE queries whose recursive term is being bound: a reference to one of them is its worktable.
    std::vector<const cte_entry*> m_recursive_terms;
    std::vector<ast::statement_ptr> m_rewritten;   // the statements SEARCH and CYCLE were written into, bound from
    std::string m_cycle_type;
    type_ref m_cycle_mark;
    std::vector<std::pair<std::string, type_ref>> m_written_added;   // for the next recursive query bound as written
    std::vector<std::vector<std::string>> m_future_ctes;   // per WITH being bound, the items after the one bound now
    bool future_cte(std::string_view n) const
    {
        for (const auto& v : m_future_ctes)
            if (std::find(v.begin(), v.end(), n) != v.end())
                return true;
        return false;
    }   // the CYCLE mark's type, as the rewritten query casts its values
    bool m_in_aggregate{false};
    bool m_my_writes{false};   // binding a MySQL INSERT, UPDATE or DELETE, whose division by zero is 1365, not NULL
    uint16_t m_outer_ids{0};   // the outer_id the next outer level's aggregate gets
    bool m_set_leaf{false};   // the next select() is a UNION's side: its unknown literals stay unknown for the UNION
    bool m_insert_leaf{false};   // the next select() is an INSERT's source: its unknown literals take the column's type
    uint32_t m_volatile_calls{0};            // volatile functions bound so far
    // A function body's frame being bound into: $n reads its n-th column (of `m_param_count`), however deep the level.
    const scope* m_param_frame{nullptr};
    size_t m_param_count{0};
    std::vector<oid> m_routines;             // the functions whose bodies are being bound, inside each other
    std::set<oid> m_recursed;                // of those, the ones whose body calls itself
    // The calls of LANGUAGE sql or plpgsql functions bound in FROM's item: the expression, its function, a set or not.
    struct from_routine
    {
        const bound::expr* e;
        const function_desc* f;
        bool set;
    };
    std::vector<from_routine> m_from_routines;
    bool m_rerun_sublinks{false};            // binding a volatile function's body: its sublinks run again per call
    uint32_t m_srfs{0};                      // set-returning calls bound so far, to find one in arguments
};

// Where an expression's text starts, for an error placed at it.
ast::loc_t start_of(const ast::expr& e);

// Structural equality of two bound expressions (GROUP BY's and ORDER BY's matching of a target).
bool same(const bound::expr& a, const bound::expr& b);

}   // namespace socketley::sql::db::detail
