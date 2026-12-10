// The planner's expression compiler: a bound expression into a db_exec program over a node's input columns, the outer
// row and the statement's parameters.  AND, OR, CASE and COALESCE compute a later argument only on the rows where it
// decides, through the mask stack, as Postgres' short-circuit evaluation does.
#include <algorithm>
#include <deque>
#include <map>
#include <mutex>
#include <utility>

#include "db_datetime.h"
#include "db_plan_internal.h"

namespace socketley::sql::db::detail
{

const resolved* intern(const func_info* f, type_ref result)
{
    // The programs point at these for as long as the process lives; there are as many as functions and result types.
    static std::mutex mu;
    static std::deque<resolved> kept;
    static std::map<std::pair<const func_info*, std::pair<type_oid, int32_t>>, const resolved*> index;
    std::lock_guard g(mu);
    const auto key = std::make_pair(f, std::make_pair(result.oid, result.typmod));
    if (const auto it = index.find(key); it != index.end())
        return it->second;
    resolved r;
    r.func = f;
    r.result = result;
    kept.push_back(std::move(r));
    index[key] = &kept.back();
    return &kept.back();
}

reg compiler::new_reg(type_ref t)
{
    m_p.regs.push_back(t);
    return static_cast<reg>(m_p.regs.size() - 1);
}

reg compiler::emit(instruction i)
{
    m_p.code.push_back(std::move(i));
    return m_p.code.back().a;
}

bool compiler::fail(std::string_view sqlstate, std::string message, ast::loc_t loc)
{
    m_err.sqlstate = std::string(sqlstate);
    m_err.message = std::move(message);
    m_err.position = loc ? loc + 1 : 0;
    return false;
}

// Whether a date or time literal reads the transaction's start ('now', 'today'): it then reads two starts apart.
bool compiler::reads_now(type_ref t, std::string_view text)
{
    const type_info* info = type_of(t.oid);
    if (!info || info->cat != category::datetime)
        return false;
    zone z = m_tz ? *m_tz : zone{};
    arena a;
    datum d1{}, d2{};
    db_error e;
    z.xact_ts = 1;
    if (!from_text(t, text, a, d1, e, &z))
        return false;
    z.xact_ts = 3 * dt::usecs_per_day + 3661 * dt::usecs_per_sec + 1;
    return from_text(t, text, a, d2, e, &z) && compare(t.oid, d1, d2) != 0;
}

// Such a literal is its text cast when the statement runs, so a cached plan reads each transaction's own start.
bool compiler::now_constant(const bound::constant& c, type_ref t, reg& out)
{
    datum d{};
    db_error e;
    if (!from_text({types::text, -1}, c.text, m_p.constant_values, d, e, m_tz))
        return fail(e.sqlstate, e.message, c.loc);
    m_p.constants.emplace_back(d, false);
    instruction k;
    k.op = opcode::constant;
    k.a = new_reg({types::text, -1});
    k.b = static_cast<uint32_t>(m_p.constants.size() - 1);
    k.type = {types::text, -1};
    const reg r = emit(std::move(k));
    instruction i;
    i.op = opcode::cast;
    i.b = r;
    i.cast = find_cast(types::text, t.oid);
    i.d = c.explicit_cast ? 1 : 0;
    i.a = new_reg(t);
    i.type = t;
    out = emit(std::move(i));
    return true;
}

bool compiler::constant(const bound::constant& c, reg& out)
{
    type_ref t = c.type.oid == types::unknown ? type_ref{types::text, -1} : c.type;
    datum d{};
    bool null = c.null;
    if (!null)
    {
        db_error e;
        if (!from_text(t, c.text, m_p.constant_values, d, e, m_tz, c.explicit_cast))
        {
            // Postgres reads the literal at its position without the typmod and applies the typmod later, where a
            // refusal has no position (numeric(4,4) of 1.0).
            db_error base;
            datum scratch{};
            const bool typmod_only = t.typmod >= 0 && t.oid != types::interval &&
                                     from_text({t.oid, -1}, c.text, m_p.constant_values, scratch, base, m_tz, c.explicit_cast);
            fail(e.sqlstate.empty() ? "22P02" : e.sqlstate, e.message, typmod_only ? 0 : c.loc);
            m_err.detail = e.detail;
            m_err.hint = e.hint;
            m_err.context = e.context;
            return false;
        }
        if (reads_now(t, c.text))
            return now_constant(c, t, out);
    }
    m_p.constants.emplace_back(d, null);
    instruction i;
    i.op = opcode::constant;
    i.a = new_reg(t);
    i.b = static_cast<uint32_t>(m_p.constants.size() - 1);
    i.type = t;
    out = emit(std::move(i));
    return true;
}

bool compiler::merge_collation(std::span<const reg> args, bool compares, ast::loc_t loc, uint32_t& coll, bool& expl,
                               ast::loc_t* coll_loc)
{
    bool conflict = false;
    coll = 0;
    expl = false;
    for (const reg r : args)
    {
        const type_ref& t = m_p.regs[r];
        if (!collatable(t.oid) || !t.coll)
            continue;
        if (const auto at = m_explicit_coll.find(r); at != m_explicit_coll.end())
        {
            if (expl && coll != t.coll)
            {
                const collator* x = collator_of(coll);
                const collator* y = collator_of(t.coll);
                return fail("42P21", "collation mismatch between explicit collations \"" + (x ? x->name : "?") +
                                         "\" and \"" + (y ? y->name : "?") + "\"", at->second);
            }
            if (!expl && coll_loc)
                *coll_loc = at->second;
            coll = t.coll, expl = true, conflict = false;
        }
        else if (!expl && coll && coll != t.coll)
            conflict = true;
        else if (!expl)
            coll = t.coll;
    }
    if (!conflict)
        return true;
    // A comparison cannot choose; anything else carries the conflict up to whatever must.
    if (compares)
        return fail("42P22", "could not determine which collation to use for string comparison", loc);
    coll = collations::conflict;
    return true;
}

bool compiler::expr(const bound::expr& e, reg& out)
{
    if (!expr_of(e, out))
        return false;
    if (collatable(e.type.oid) && e.type.coll)
        m_p.regs[out].coll = e.type.coll;
    if (e.explicit_coll)
        m_explicit_coll[out] = e.coll_loc;
    return true;
}

bool compiler::expr_of(const bound::expr& e, reg& out)
{
    const bool qual = std::exchange(m_qual, false);
    // An expression a node below already computed (a group key, an aggregate, a window call) is that column.
    for (const auto& [x, col] : m_l.computed)
        if (same(*x, e))
        {
            instruction i;
            i.op = opcode::column;
            i.a = new_reg(e.type);
            i.b = col;
            i.type = e.type;
            out = emit(std::move(i));
            return true;
        }
    switch (e.k)
    {
    case bound::kind::column:
    {
        const auto& c = static_cast<const bound::column&>(e);
        if (column_reads* r = reads_being_noted())
            r->note(static_cast<uint16_t>(c.levels_up), c.rte, c.attno);
        instruction i;
        i.type = e.type;
        i.a = new_reg(e.type);
        if (c.levels_up == 0)
        {
            const auto it = m_l.cols.find({c.rte, c.attno});
            if (it != m_l.cols.end())
            {
                i.op = opcode::column;
                i.b = it->second;
                out = emit(std::move(i));
                return true;
            }
        }
        const auto it = m_l.outer.find({static_cast<uint16_t>(c.levels_up), c.rte, c.attno});
        if (it == m_l.outer.end())
            return fail("XX000", "the planner lost a column of " + std::to_string(c.rte) + "." + std::to_string(c.attno),
                        e.loc);
        i.op = opcode::outer;
        i.b = it->second;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::constant:
        return constant(static_cast<const bound::constant&>(e), out);
    case bound::kind::param:
    {
        instruction i;
        i.op = opcode::param;
        i.a = new_reg(e.type);
        i.b = static_cast<uint32_t>(static_cast<const bound::param&>(e).number - 1);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::call:
    {
        const auto& c = static_cast<const bound::call&>(e);
        // A strict call with a NULL constant among its arguments is NULL, as Postgres folds it: of the others only those
        // that read nothing are still computed, for their errors.
        if (c.func->strict && !c.func->set_returning &&
            std::any_of(c.args.begin(), c.args.end(), [](const bound::expr_ptr& a) { return null_constant(*a); }))
        {
            for (const auto& a : c.args)
                if (reg r; reads_nothing(*a) && !expr(*a, r))
                    return false;
            return null_of(e.type, out);
        }
        instruction i;
        i.op = opcode::call;
        for (const auto& a : c.args)
        {
            reg r;
            if (!expr(*a, r))
                return false;
            i.args.push_back(r);
        }
        bool explicit_coll = false;
        ast::loc_t coll_loc = 0;
        if (!merge_collation(i.args, !c.op.empty() && e.type.oid == types::bool_, e.loc, i.coll, explicit_coll, &coll_loc))
            return false;
        i.func = intern(c.func, e.type);
        i.a = new_reg(collatable(e.type.oid) ? type_ref{e.type.oid, e.type.typmod, i.coll} : e.type);
        if (explicit_coll && collatable(e.type.oid))
            m_explicit_coll[i.a] = coll_loc;
        i.type = e.type;
        i.c = c.variadic_array ? 1 : 0;   // the last argument's elements are the variadic arguments
        i.d = c.domains.empty() ? c.arg_domain : 0;   // pg_typeof's argument's domain, its register the base type
        i.domains_from = static_cast<uint32_t>(m_p.domains.size());
        for (const auto& rule : c.domains)
        {
            std::shared_ptr<domain_program> d;
            if (!domain_program_of(*rule, false, 0, d))
                return false;
            m_p.domains.push_back(std::move(d));
        }
        i.domains_to = static_cast<uint32_t>(m_p.domains.size());
        if (!c.domains.empty())
            i.b = c.arg_domain;

        if (c.func->vol == volatility::volatile_)
            m_p.volatile_ = true;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::cast:
    {
        const auto& c = static_cast<const bound::cast&>(e);
        reg r;
        if (!expr(*c.arg, r))
            return false;
        if (c.domain)
            return domain_check(c, r, out);
        if (!c.field_domains.empty())
        {
            instruction i;
            i.op = opcode::field_domains;
            i.b = r;
            i.domains_from = static_cast<uint32_t>(m_p.domains.size());
            for (const auto& rule : c.field_domains)
            {
                std::shared_ptr<domain_program> d;
                if (!domain_program_of(*rule, false, c.domain_position, d))
                    return false;
                m_p.domains.push_back(std::move(d));
            }
            i.domains_to = static_cast<uint32_t>(m_p.domains.size());
            i.a = new_reg(e.type);
            i.type = e.type;
            out = emit(std::move(i));
            return true;
        }
        instruction i;
        i.op = opcode::cast;
        i.b = r;
        i.cast = c.how;
        // CAST and :: cut varchar(n) and char(n) to fit; an implicit or assignment one refuses (22001).
        i.d = c.explicit_ ? 1 : 0;
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::not_:
    {
        reg r;
        if (!expr(*static_cast<const bound::list&>(e).args[0], r))
            return false;
        out = unary(opcode::not_, r, e.type);
        return true;
    }
    case bound::kind::and_:
    case bound::kind::or_:
    {
        // a AND b: b only where a is not false; a OR b: b only where a is not true; NULL takes part as SQL says.
        const auto& l = static_cast<const bound::list&>(e);
        const bool is_and = e.k == bound::kind::and_;
        // A qual's AND is its list: each conjunct a qual itself, read only where all before it were true.
        const bool list = qual && is_and;
        reg acc;
        m_qual = list;
        if (!expr(*l.args[0], acc))
            return false;
        for (size_t k = 1; k < l.args.size(); ++k)
        {
            const reg undecided = unary(list     ? opcode::is_true
                                        : is_and ? opcode::is_not_false
                                                 : opcode::is_not_true,
                                        acc, {types::bool_, -1});
            push(opcode::mask_true, undecided);
            reg next;
            m_qual = list;
            if (!expr(*l.args[k], next))
                return false;
            const reg both = binary(is_and ? opcode::and_ : opcode::or_, acc, next, {types::bool_, -1});
            choose(acc, both);
            pop();
        }
        out = acc;
        return true;
    }
    case bound::kind::case_:
    {
        // Each WHEN's rows take its result; the rows no WHEN took go on to the next, ELSE at the end.
        const auto& c = static_cast<const bound::case_&>(e);
        reg result;
        if (!null_of(e.type, result))
            return false;
        size_t pushed = 0;
        for (const auto& [w, t] : c.whens)
        {
            reg cond;
            if (!expr(*w, cond))
                return false;
            push(opcode::mask_true, cond);
            reg val;
            if (!expr(*t, val))
                return false;
            choose(result, val);
            pop();
            push(opcode::mask_not_true, cond);
            ++pushed;
        }
        if (c.otherwise)
        {
            reg val;
            if (!expr(*c.otherwise, val))
                return false;
            choose(result, val);
        }
        for (size_t k = 0; k < pushed; ++k)
            pop();
        out = result;
        return true;
    }
    case bound::kind::coalesce:
    {
        // The first argument not NULL: each later one only on the rows still NULL.
        const auto& l = static_cast<const bound::list&>(e);
        reg acc;
        if (!expr(*l.args[0], acc))
            return false;
        for (size_t k = 1; k < l.args.size(); ++k)
        {
            push(opcode::mask_null, acc);
            reg next;
            if (!expr(*l.args[k], next))
                return false;
            choose(acc, next);
        }
        for (size_t k = 1; k < l.args.size(); ++k)
            pop();
        out = acc;
        return true;
    }
    case bound::kind::nullif:
    {
        // NULLIF(a, b): NULL where a = b, else a.
        const auto& l = static_cast<const bound::list&>(e);
        reg a, b;
        if (!expr(*l.args[0], a) || !expr(*l.args[1], b))
            return false;
        const reg eq = binary(opcode::eq, a, b, {types::bool_, -1}, l.args[0]->type);
        reg null;
        if (!null_of(e.type, null))
            return false;
        push(opcode::mask_true, eq);
        choose(a, null);
        pop();
        out = a;
        return true;
    }
    case bound::kind::greatest:
    case bound::kind::least:
    {
        // NULLs are left out; the result is NULL only where all are.
        const auto& l = static_cast<const bound::list&>(e);
        reg acc;
        if (!expr(*l.args[0], acc))
            return false;
        for (size_t k = 1; k < l.args.size(); ++k)
        {
            reg next;
            if (!expr(*l.args[k], next))
                return false;
            // acc takes next where acc is NULL, or where next is not NULL and beats it.
            push(opcode::mask_null, acc);
            choose(acc, next);
            pop();
            const reg beats = binary(e.k == bound::kind::greatest ? opcode::gt : opcode::lt, next, acc,
                                     {types::bool_, -1}, e.type);
            push(opcode::mask_true, beats);
            choose(acc, next);
            pop();
        }
        out = acc;
        return true;
    }
    case bound::kind::null_test:
    case bound::kind::bool_test:
    {
        const auto& t = static_cast<const bound::test&>(e);
        reg r;
        if (!expr(*t.arg, r))
            return false;
        opcode op = opcode::is_null;
        if (e.k == bound::kind::null_test)
            op = t.negated ? opcode::is_not_null : opcode::is_null;
        else
            switch (t.w)
            {
            case bound::test::what::true_: op = t.negated ? opcode::is_not_true : opcode::is_true; break;
            case bound::test::what::false_: op = t.negated ? opcode::is_not_false : opcode::is_false; break;
            default: op = t.negated ? opcode::is_not_unknown : opcode::is_unknown; break;
            }
        out = unary(op, r, e.type);
        return true;
    }
    case bound::kind::distinct:
    {
        const auto& t = static_cast<const bound::test&>(e);
        reg a, b;
        if (!expr(*t.arg, a) || !expr(*t.other, b))
            return false;
        instruction i;
        i.op = t.negated ? opcode::is_not_distinct : opcode::is_distinct;
        i.b = a;
        i.c = b;
        i.func = intern(t.cmp, {types::bool_, -1});
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::in_list:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        // NULL IN (...) is NULL, as Postgres folds each of its comparisons; the items that read nothing still computed.
        if (null_constant(*q.left))
        {
            for (const auto& x : q.items)
                if (reg r; reads_nothing(*x) && !expr(*x, r))
                    return false;
            return null_of(e.type, out);
        }
        reg l;
        if (!expr(*q.left, l))
            return false;
        // As Postgres builds it: the items that read nothing in one comparison with the list, then each other item on
        // its own, only for the rows still undecided (IN: not yet true, NOT IN: not yet false).
        std::vector<const bound::expr*> fixed, varying;
        for (const auto& x : q.items)
            (reads_nothing(*x) ? fixed : varying).push_back(x.get());
        if (fixed.size() == 1 && !varying.empty())
        {
            varying.insert(varying.begin(), fixed[0]);
            fixed.clear();
        }
        const auto compare = [&](const std::vector<const bound::expr*>& items, reg& r) {
            instruction i;
            i.op = opcode::in_list;
            i.b = l;
            for (const bound::expr* x : items)
            {
                reg v;
                if (!expr(*x, v))
                    return false;
                i.args.push_back(v);
            }
            std::vector<reg> all{l};
            all.insert(all.end(), i.args.begin(), i.args.end());
            if (bool expl = false; !merge_collation(all, true, e.loc, i.coll, expl))
                return false;
            i.func = intern(q.cmp, {types::bool_, -1});
            i.a = new_reg(e.type);
            i.type = e.type;
            // NOT IN is <> ALL: the list compares with <>, and every item must hold.
            i.d = q.all ? 1 : 0;
            r = emit(std::move(i));
            return true;
        };
        reg acc = 0;
        bool have = false;
        if (!fixed.empty())
        {
            if (!compare(fixed, acc))
                return false;
            have = true;
        }
        for (const bound::expr* x : varying)
        {
            if (!have)
            {
                if (!compare({x}, acc))
                    return false;
                have = true;
                continue;
            }
            // NOT IN as a qual is Postgres' AND of its comparisons, flattened into the list.
            const reg undecided = unary(q.all ? (qual ? opcode::is_true : opcode::is_not_false) : opcode::is_not_true,
                                        acc, {types::bool_, -1});
            push(opcode::mask_true, undecided);
            reg next;
            if (!compare({x}, next))
                return false;
            choose(acc, binary(q.all ? opcode::and_ : opcode::or_, acc, next, {types::bool_, -1}));
            pop();
        }
        out = acc;
        return true;
    }
    case bound::kind::any_all:
    {
        const auto& q = static_cast<const bound::quantified&>(e);
        reg l, a;
        if (!expr(*q.left, l) || !expr(*q.array, a))
            return false;
        instruction i;
        i.op = q.all ? opcode::all_op : opcode::any_op;
        i.b = l;
        i.c = a;
        if (bool expl = false; !merge_collation(std::span<const reg>(&l, 1), true, e.loc, i.coll, expl))
            return false;
        i.func = intern(q.cmp, {types::bool_, -1});
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::array:
    {
        const auto& l = static_cast<const bound::list&>(e);
        instruction i;
        i.op = opcode::array_build;
        for (const auto& x : l.args)
        {
            reg r;
            if (!expr(*x, r))
                return false;
            i.args.push_back(r);
        }
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::subscript:
    {
        const auto& s = static_cast<const bound::subscript&>(e);
        reg base, lo = 0;
        if (!expr(*s.base, base))
            return false;
        instruction i;
        i.op = opcode::subscript;
        i.b = base;
        i.d = UINT32_MAX;
        if (s.ranges.size() == 1 && (s.slices.empty() || !s.slices[0]) && s.ranges[0].first)
        {
            // One index, the common case: c holds it.
            if (!expr(*s.ranges[0].first, lo))
                return false;
            i.c = lo;
        }
        else
        {
            // Every other form: args hold each range's bounds in pairs (no_bound where one is left out), d the slices.
            i.c = UINT32_MAX;
            i.d = 0;
            for (size_t k = 0; k < s.ranges.size(); ++k)
            {
                for (const bound::expr_ptr* x : {&s.ranges[k].first, &s.ranges[k].second})
                {
                    reg r = no_bound;
                    if (*x && !expr(**x, r))
                        return false;
                    i.args.push_back(r);
                }
                if (k < s.slices.size() && s.slices[k])
                    i.d |= 1u << k;
            }
        }
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::sublink:
        return m_sublink ? m_sublink(static_cast<const bound::sublink&>(e), *this, out)
                         : fail("XX000", "a sublink where the planner takes none", e.loc);
    case bound::kind::aggregate:
    case bound::kind::grouping:
    {
        // One of an outer level: the column the sublink was handed of it.
        const uint16_t up = e.k == bound::kind::aggregate ? static_cast<const bound::aggregate&>(e).levels_up
                                                          : static_cast<const bound::list&>(e).levels_up;
        const uint16_t id = e.k == bound::kind::aggregate ? static_cast<const bound::aggregate&>(e).outer_id
                                                          : static_cast<const bound::list&>(e).outer_id;
        const auto it = up ? m_l.outer.find({up, bound::outer_column, id}) : m_l.outer.end();
        if (it == m_l.outer.end())
            return fail(e.k == bound::kind::grouping ? "42803" : "XX000",
                        e.k == bound::kind::grouping ? "GROUPING is allowed only where its query's groups are"
                                                     : "an aggregate call the planner did not place below",
                        e.loc);
        instruction i;
        i.op = opcode::outer;
        i.a = new_reg(e.type);
        i.b = it->second;
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::window:
        return fail("XX000", "an aggregate or window call the planner did not place below", e.loc);
    case bound::kind::default_:
        return fail("XX000", "a DEFAULT the planner did not replace", e.loc);
    case bound::kind::row:
    {
        const auto& l = static_cast<const bound::list&>(e);
        instruction i;
        i.op = opcode::row_build;
        for (const auto& x : l.args)
        {
            reg r;
            if (!expr(*x, r))
                return false;
            i.args.push_back(r);
        }
        i.names = l.names;
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    case bound::kind::field:
    {
        const auto& f = static_cast<const bound::field&>(e);
        reg base;
        if (!expr(*f.base, base))
            return false;
        instruction i;
        i.op = opcode::record_field;
        i.b = base;
        i.c = f.attno;
        i.a = new_reg(e.type);
        i.type = e.type;
        out = emit(std::move(i));
        return true;
    }
    }
    return fail("XX000", "an expression the planner does not know", e.loc);
}

reg compiler::unary(opcode op, reg r, type_ref t)
{
    instruction i;
    i.op = op;
    i.b = r;
    i.a = new_reg(t);
    i.type = t;
    return emit(std::move(i));
}

reg compiler::binary(opcode op, reg a, reg b, type_ref t, type_ref operand)
{
    instruction i;
    i.op = op;
    i.b = a;
    i.c = b;
    i.a = new_reg(t);
    // The typed comparisons name their operands' type, which they compare by.
    i.type = (op == opcode::eq || op == opcode::lt || op == opcode::gt) && operand.oid ? operand : t;
    // GREATEST and LEAST compare by their arguments' collation, an explicit one first.
    if (collatable(i.type.oid))
        for (const reg r : {a, b})
            if (const uint32_t c = m_p.regs[r].coll; c && (!i.coll || m_explicit_coll.count(r)))
                i.coll = c;
    if (i.type.oid != t.oid)
        m_p.regs.back() = t;
    return emit(std::move(i));
}

bool compiler::domain_program_of(const bound::domain_rule& rule, bool elements, uint32_t position,
                                 std::shared_ptr<domain_program>& out)
{
    auto d = std::make_shared<domain_program>();
    d->id = rule.domain;
    d->name = rule.name;
    d->base = rule.base;
    d->not_null = rule.not_null;
    d->elements = elements;
    d->position = position;
    layout one;
    one.cols[{0, 1}] = 0;
    for (const auto& [name, check] : rule.checks)
    {
        program p;
        compiler sub(p, one, m_tz, m_err, nullptr);
        reg r;
        if (!sub.expr(*check, r))
            return false;
        p.result = r;
        p.type = {types::bool_, -1};
        d->checks.emplace_back(name, std::move(p));
    }
    if (rule.elements)
    {
        std::shared_ptr<domain_program> each;
        if (!domain_program_of(*rule.elements, true, position, each))
            return false;
        each->base = rule.elements->base;
        d->each = std::move(each);
    }
    out = std::move(d);
    return true;
}

bool compiler::domain_check(const bound::cast& c, reg value, reg& out)
{
    std::shared_ptr<domain_program> d;
    if (!domain_program_of(*c.domain, c.domain_elements, c.domain_position, d))
        return false;
    // A literal's place is for what the array's input checks, its elements; the domain's own checks run after it.
    if (!c.domain_elements && d->each)
        d->position = 0;
    const type_info* ti = type_of(c.type.oid);
    d->base = c.domain_elements && ti && ti->element ? type_ref{ti->element, -1} : c.type;
    m_p.domains.push_back(std::move(d));
    instruction i;
    i.op = opcode::domain_check;
    i.b = value;
    i.c = static_cast<uint32_t>(m_p.domains.size() - 1);
    i.a = new_reg(c.type);
    i.type = c.type;
    out = emit(std::move(i));
    return true;
}

bool compiler::null_constant(const bound::expr& e)
{
    switch (e.k)
    {
    case bound::kind::constant: return static_cast<const bound::constant&>(e).null;
    case bound::kind::cast:
        return !static_cast<const bound::cast&>(e).domain && null_constant(*static_cast<const bound::cast&>(e).arg);
    case bound::kind::call:
    {
        // Folded from the bottom up, as Postgres folds: a strict call over a NULL constant is one.
        const auto& c = static_cast<const bound::call&>(e);
        return c.func->strict && !c.func->set_returning &&
               std::any_of(c.args.begin(), c.args.end(), [](const bound::expr_ptr& a) { return null_constant(*a); });
    }
    default: return false;
    }
}

bool compiler::reads_nothing(const bound::expr& e)
{
    switch (e.k)
    {
    case bound::kind::column:
    case bound::kind::param:
    case bound::kind::sublink:
    case bound::kind::aggregate:
    case bound::kind::window:
    case bound::kind::grouping:
    case bound::kind::default_:
        return false;
    case bound::kind::call:
        if (static_cast<const bound::call&>(e).func->vol != volatility::immutable)
            return false;
        break;
    default: break;
    }
    bool pure = true;
    each_child(e, [&](const bound::expr& x) { pure = pure && reads_nothing(x); });
    return pure;
}

bool compiler::null_of(type_ref t, reg& out)
{
    bound::constant c;
    c.null = true;
    c.type = t.oid == types::unknown ? type_ref{types::text, -1} : t;
    return constant(c, out);
}

void compiler::push(opcode op, reg r)
{
    instruction i;
    i.op = op;
    i.a = r;
    m_p.code.push_back(std::move(i));
}

void compiler::pop()
{
    instruction i;
    i.op = opcode::mask_pop;
    m_p.code.push_back(std::move(i));
}

void compiler::choose(reg into, reg from)
{
    instruction i;
    i.op = opcode::choose;
    i.a = into;
    i.b = from;
    m_p.code.push_back(std::move(i));
}

column_reads*& reads_being_noted()
{
    thread_local column_reads* r = nullptr;
    return r;
}

bool compile(const bound::expr& e, const layout& l, const plan_options& o, plan_error& err, program& out,
             const compiler::sublink_fn& sublinks, bool qual)
{
    out = program{};
    compiler c(out, l, o.time_zone, err, sublinks);
    reg r;
    if (!(qual ? c.qual(e, r) : c.expr(e, r)))
        return false;
    out.result = r;
    out.type = e.type.oid == types::unknown ? type_ref{types::text, -1} : e.type;
    if (collatable(out.type.oid))
        out.type.coll = out.regs[r].coll;
    mark_row_free(out);
    return true;
}

}   // namespace socketley::sql::db::detail
