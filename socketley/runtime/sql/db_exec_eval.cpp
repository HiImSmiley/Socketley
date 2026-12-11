// db_exec's program interpreter: a program's instructions over a batch, column at a time, each writing only the rows
// of the mask on top of the stack (plan sqldb_P61 8.7.3).
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>

#include "db_datetime.h"
#include "db_exec_internal.h"
#include "db_vector.h"
#include "db_json.h"

namespace socketley::sql::db::exec
{

namespace
{

// The main thread's stack grows on demand up to RLIMIT_STACK, and the kernel leaves at least 128 MB below it free:
// 112 MB holds the deepest recursion Postgres' 2 MB allows (sumto at 6867 levels takes 36 MB in a Dev build).
void grow_main_stack()
{
    if (::getpid() != static_cast<pid_t>(::syscall(SYS_gettid)))
        return;
    rlimit r{};
    if (::getrlimit(RLIMIT_STACK, &r) != 0 || r.rlim_cur == RLIM_INFINITY)
        return;
    const rlim_t want = r.rlim_max == RLIM_INFINITY ? rlim_t{112} << 20 : std::min(rlim_t{112} << 20, r.rlim_max);
    if (r.rlim_cur < want)
    {
        r.rlim_cur = want;
        if (::setrlimit(RLIMIT_STACK, &r) != 0) {}
    }
}

}   // namespace

bool stack_short()
{
    // The lowest address of this thread's stack, read once; the main thread's grows into the gap below it first.
    static thread_local const char* low = [] {
        grow_main_stack();
        pthread_attr_t a;
        void* addr = nullptr;
        size_t size = 0;
        if (pthread_getattr_np(pthread_self(), &a) != 0)
            return static_cast<const char*>(nullptr);
        pthread_attr_getstack(&a, &addr, &size);
        pthread_attr_destroy(&a);
        return static_cast<const char*>(addr);
    }();
    const char here = 0;
    return low && reinterpret_cast<uintptr_t>(&here) - reinterpret_cast<uintptr_t>(low) < 512 * 1024;
}


namespace
{

using mask = std::array<uint64_t, 4>;

bool on(const mask& m, uint16_t i) { return (m[i >> 6] >> (i & 63)) & 1; }
void set(mask& m, uint16_t i) { m[i >> 6] |= uint64_t{1} << (i & 63); }

mask all_rows(uint16_t rows)
{
    mask m{};
    for (uint16_t i = 0; i < rows; ++i)
        set(m, i);
    return m;
}

// The bits of word `w` of `m` that stand for rows `from` .. `rows - 1`.
uint64_t word_of(const mask& m, uint16_t rows, uint16_t from, unsigned w)
{
    uint64_t b = m[w];
    if (w == from >> 6u)
        b &= ~uint64_t{0} << (from & 63u);
    if (rows < (w + 1) * 64u)
        b &= rows > w * 64u ? (uint64_t{1} << (rows - w * 64u)) - 1 : 0;
    return b;
}

// For each row of the top mask, from `from` on, a word of the mask at a time.
template <typename F>
void each(const mask& m, uint16_t rows, uint16_t from, F&& f)
{
    for (unsigned w = from >> 6u; w * 64u < rows; ++w)
        for (uint64_t b = word_of(m, rows, from, w); b; b &= b - 1)
            f(static_cast<uint16_t>(w * 64u + static_cast<unsigned>(__builtin_ctzll(b))));
}

// `src`'s values and NULLs at the rows of `m` into `dst`, a word of rows at a time.
void copy_rows(column& dst, const column& src, const mask& m, uint16_t rows, uint16_t from)
{
    for (unsigned w = from >> 6u; w * 64u < rows; ++w)
    {
        const uint64_t b = word_of(m, rows, from, w);
        dst.nulls[w] = (dst.nulls[w] & ~b) | (src.nulls[w] & b);
        if (b == ~uint64_t{0})
            std::memcpy(&dst.values[w * 64u], &src.values[w * 64u], 64 * sizeof(datum));
        else
            for (uint64_t r = b; r; r &= r - 1)
                dst.values[w * 64u + static_cast<unsigned>(__builtin_ctzll(r))] = src.values[w * 64u + static_cast<unsigned>(__builtin_ctzll(r))];
    }
}

// One value, or NULL, at the rows of `m` of `dst`.
void fill_rows(column& dst, const datum& v, bool null, const mask& m, uint16_t rows, uint16_t from)
{
    for (unsigned w = from >> 6u; w * 64u < rows; ++w)
    {
        const uint64_t b = word_of(m, rows, from, w);
        dst.nulls[w] = null ? dst.nulls[w] | b : dst.nulls[w] & ~b;
        for (uint64_t r = b; r; r &= r - 1)
            dst.values[w * 64u + static_cast<unsigned>(__builtin_ctzll(r))] = v;
    }
}

// A value held to its column's typmod: varchar(n) and char(n) cut (explicit) or refused (22001), numeric(p, s)
// rounded and checked, time and timestamp(p) rounded, interval's fields and precision.
bool hold(type_ref t, datum& d, arena& a, bool explicit_cast, db_error& e)
{
    if (t.typmod < 0)
        return true;
    // An array's typmod is its elements': each held to it, as array_map applies the element's length coercion.
    if (const type_info* info = type_of(t.oid); info && info->cat == category::array)
    {
        array_value v;
        array_read(d.s, a, v);
        for (size_t k = 0; k < v.items.size(); ++k)
            if (!v.nulls[k] && !hold(type_ref{info->element, t.typmod}, v.items[k], a, explicit_cast, e))
                return false;
        d.s = array_write(v, a);
        return true;
    }
    switch (t.oid)
    {
    case types::varchar:
    case types::bpchar:
    {
        std::string s(d.s.view());
        if (!hold_string(t, s, e, explicit_cast))
            return false;
        d.s = a.own(std::move(s));
        return true;
    }
    case types::numeric:
    {
        if (!d.num->finite())
            return true;
        const int32_t m = t.typmod - 4;
        const int p = (m >> 16) & 0xffff;
        int s = m & 0x7ff;
        if (s & 0x400)
            s -= 0x800;
        numeric n = *d.num;
        std::string why;
        if (!n.apply_typmod(p, s, why))
        {
            e = db_error{"22003", "numeric field overflow", why};
            return false;
        }
        d.num = a.own(std::move(n));
        return true;
    }
    case types::time:
    case types::timestamp:
    case types::timestamptz:
        if (d.i64 != dt::ts_pos_inf && d.i64 != dt::ts_neg_inf)
            d.i64 = dt::round_precision(d.i64, t.typmod);
        return true;
    case types::timetz:
    {
        int64_t us = 0;
        int32_t west = 0;
        decode_timetz(d.s.view(), us, west);
        d.s = a.own(encode_timetz(dt::round_precision(us, t.typmod), west));
        return true;
    }
    case types::vector:
    case types::halfvec:
    case types::sparsevec: return vec::hold(t.oid, d.s.view(), t.typmod, e);
    case types::bit:
    case types::varbit:
    {
        std::string s(d.s.view());
        if (!hold_bits(t, s, explicit_cast, e))
            return false;
        d.s = a.own(std::move(s));
        return true;
    }
    case types::interval:
    {
        bool overflow = false;
        d.iv = dt::apply_interval_typmod(d.iv, t.typmod, &overflow);
        if (overflow)
        {
            e = db_error{"22008", "interval out of range"};
            return false;
        }
        return true;
    }
    default: return true;
    }
}

// `null` set where the cast answers NULL for a value (a JSON null cast to a scalar).
bool cast_value(const instruction& in, type_oid from, datum& d, eval_context& cx, db_error& e, bool* null = nullptr)
{
    const cast_info* c = in.cast;
    if (c && c->how == cast_info::method::function)
    {
        const bool nulls[1] = {false};
        datum out{};
        bool out_null = false;
        const type_oid types1[1] = {from};
        cx.types = types1;
        if (!c->fn(cx, std::span<const datum>(&d, 1), std::span<const bool>(nulls, 1), out, out_null, e))
            return false;
        if (out_null)
        {
            if (null)
                *null = true;
            return true;
        }
        d = out;
    }
    else if (const type_info *tf = type_of(from), *tt = type_of(in.type.oid);
             c && c->how == cast_info::method::io && tf && tt && tf->cat == category::array && tt->cat == category::array)
    {
        // array_map: each element through the element's own cast (bool to text is true, numeric to int rounds).
        const cast_info* el = find_cast(tf->element, tt->element);
        array_value v;
        array_read(d.s, *cx.out, v);
        for (size_t k = 0; k < v.items.size(); ++k)
        {
            if (v.nulls[k] || !el)
                continue;
            datum x = v.items[k];
            if (el->how == cast_info::method::function)
            {
                const bool nulls[1] = {false};
                const type_oid types1[1] = {tf->element};
                cx.types = types1;
                bool out_null = false;
                datum out{};
                if (!el->fn(cx, std::span<const datum>(&x, 1), std::span<const bool>(nulls, 1), out, out_null, e))
                    return false;
                x = out;
            }
            else if (el->how == cast_info::method::io)
            {
                std::string s;
                to_text(type_ref{tf->element, -1}, x, s, cx.tz);
                if (!from_text(type_ref{tt->element, -1}, s, *cx.out, x, e, cx.tz, in.d == 1))
                    return false;
            }
            v.items[k] = x;
        }
        v.elem = tt->element;
        d.s = array_write(v, *cx.out);
    }
    else if (c && c->how == cast_info::method::io)
    {
        std::string s;
        to_text(type_ref{from, -1}, d, s, cx.tz);
        // An explicit cast to a string type cuts it to its length; the typmod comes after.
        if (!from_text(type_ref{in.type.oid, -1}, s, *cx.out, d, e, cx.tz, true))
            return false;
    }
    // An integer to bit(n) keeps its low n bits, sign-extended past its width, where hold() would keep the high ones.
    if (in.type.oid == types::bit && (from == types::int4 || from == types::int8) && in.type.typmod > 0)
    {
        std::string packed, low;
        uint32_t bits = 0;
        decode_bits(d.s.view(), packed, bits);
        const auto n = static_cast<uint32_t>(in.type.typmod);
        low.assign((n + 7) / 8, '\0');
        for (uint32_t i = 0; i < n; ++i)
        {
            const int64_t from_bit = static_cast<int64_t>(bits) - n + i;
            const uint32_t src = from_bit < 0 ? 0 : static_cast<uint32_t>(from_bit);
            if ((static_cast<uint8_t>(packed[src / 8]) >> (7 - src % 8)) & 1)
                low[i / 8] = static_cast<char>(low[i / 8] | (0x80 >> (i % 8)));
        }
        d.s = cx.out->own(encode_bits(low, n));
        return true;
    }
    return hold(in.type, d, *cx.out, in.d == 1, e);
}

// The truth of a boolean register row: 1 true, 0 false, -1 NULL.
int truth(const column& c, uint16_t i) { return c.null(i) ? -1 : c.values[i].b ? 1 : 0; }

void put_bool(column& c, uint16_t i, int v)
{
    c.set_null(i, v < 0);
    if (v >= 0)
        c.values[i].b = v == 1;
}

bool call_fn(const resolved* r, std::span<const datum> args, std::span<const bool> nulls, std::span<const type_oid> types,
             eval_context& cx, datum& out, bool& null, db_error& e)
{
    const func_info* f = r->func;
    if (f->strict && std::any_of(nulls.begin(), nulls.end(), [](bool b) { return b; }))
        return null = true, true;
    if (!f->fn)
    {
        if (f->routine && cx.host)
        {
            cx.types = types;
            null = false;
            out = datum{};
            return cx.host->call_routine(*f->routine, cx, args, nulls, out, null, e);
        }
        e = db_error{"0A000", "function " + std::string(f->name) + " is not supported here"};
        return false;
    }
    cx.types = types;
    null = false;
    out = datum{};
    return f->fn(cx, args, nulls, out, null, e);
}

// The text of a sublink's arguments, to find its earlier result.
std::string key_of(const row_ref& r, const program& p, const instruction& in)
{
    std::string k;
    std::vector<type_ref> t;
    for (const reg a : in.args)
        t.push_back(p.regs[a]);
    const std::unique_ptr<bool[]> nb(new bool[r.nulls.size() + 1]);
    for (size_t i = 0; i < r.nulls.size(); ++i)
        nb[i] = r.nulls[i];
    encode_row(t, r.values, std::span<const bool>(nb.get(), r.nulls.size()), k);
    return k;
}

}   // namespace

void copy_value(const type_ref& t, const datum& d, arena& a, datum& out)
{
    const type_info* i = type_of(t.oid);
    out = d;
    if (!i)
        return;
    if (i->rep == phys::bytes)
        out.s = a.copy(d.s.view());
    else if (i->rep == phys::numeric && d.num)
        out.num = a.own(numeric(*d.num));
}

bool check_domain_value(const domain_program& d, const datum& v, bool null, env& e, db_error& err)
{
    if (null && d.not_null)
    {
        err = db_error{"23502", "domain " + d.name + " does not allow null values"};
        err.position = d.position;
        return false;
    }
    batch b;
    b.reset(1);
    b.cols[0].type = d.base;
    b.cols[0].values[0] = v;
    b.cols[0].set_null(0, null);
    b.rows = 1;
    evaluator ev;
    for (const auto& [name, check] : d.checks)
    {
        // The check's own failure is the caller's to report, not the statement's yet.
        db_error before = std::move(e.err);
        e.err = db_error{};
        const bool ran = run_program(check, &b, 1, nullptr, e, ev) == eval_status::ok && !e.failed();
        db_error got = std::move(e.err);
        e.err = std::move(before);
        if (!ran)
        {
            err = got.sqlstate.empty() ? db_error{"0A000", "a domain's CHECK that waits is not supported"} : got;
            return false;
        }
        const column& r = ev.regs[check.result];
        if (!r.null(0) && !r.values[0].b)
        {
            err = db_error{"23514", "value for domain " + d.name + " violates check constraint \"" + name + "\""};
            err.position = d.position;
            return false;
        }
    }
    return null || !d.each || check_domain_elements(*d.each, v, e, err);
}

bool check_domain_elements(const domain_program& d, const datum& v, env& e, db_error& err)
{
    arena scratch;
    array_value items;
    if (!array_read(v.s, scratch, items))
        return true;
    for (size_t k = 0; k < items.items.size(); ++k)
        if (!check_domain_value(d, items.items[k], items.nulls[k], e, err))
            return false;
    return true;
}

// The values of `src` the mask selects (each element with `elements`) against the domain, as Postgres'
// ExecEvalConstraintNotNull and ExecEvalConstraintCheck; false once e failed.
static bool check_domain(const domain_program& d, const column& src, const mask& m, uint16_t rows, uint16_t first_row,
                  env& e)
{
    bool ok = true;
    db_error err;
    each(m, rows, first_row, [&](uint16_t i) {
        if (!ok || (d.elements && src.null(i)))
            return;
        ok = d.elements ? check_domain_elements(d, src.values[i], e, err)
                        : check_domain_value(d, src.values[i], src.null(i), e, err);
    });
    if (!ok)
        e.fail(std::move(err));
    return ok;
}

bool check_field_domains(type_ref t, const datum& v, const domain_checker& ds, db_error& err)
{
    const type_info* ti = type_of(t.oid);
    arena a;
    if (ti && ti->cat == category::array)
    {
        if (!composite_of(ti->element))
            return true;
        array_value av;
        if (!array_read(v.s, a, av))
            return true;
        for (size_t k = 0; k < av.items.size(); ++k)
            if (!av.nulls[k] && !check_field_domains({ti->element, -1}, av.items[k], ds, err))
                return false;
        return true;
    }
    const std::shared_ptr<const composite_shape> sh = composite_of(t.oid);
    record_value r;
    if (!sh || !record_read(v.s, a, r))
        return true;
    for (size_t i = 0; i < r.values.size() && i < sh->types.size(); ++i)
    {
        if (i < sh->domains.size() && sh->domains[i] && !ds.check(sh->domains[i], sh->types[i], r.values[i], r.nulls[i], err))
            return false;
        if (!r.nulls[i] && !check_field_domains(sh->types[i], r.values[i], ds, err))
            return false;
    }
    return true;
}

bool domain_set::check(type_oid domain, type_ref t, const datum& v, bool null, db_error& err) const
{
    for (const auto& d : rules)
        if (d->id == domain)
        {
            // A field of the domain's array: each element is the domain's.
            const type_info* ti = type_of(t.oid);
            if (ti && ti->cat == category::array && d->base.oid != t.oid)
                return null || check_domain_elements(*d, v, *e, err);
            return check_domain_value(*d, v, null, *e, err);
        }
    return true;
}

eval_status run_program(const program& p, const batch* input, uint16_t rows, const row_ref* outer, env& e, evaluator& ev)
{
    if (ev.regs.empty())
        ev.regs = take_columns(p.regs.size());
    else if (ev.regs.size() < p.regs.size())
        ev.regs.resize(p.regs.size());
    // A run that waited goes on where it stopped; any other starts afresh.
    const bool resuming = ev.resume_prog == &p && ev.resume_pc != SIZE_MAX;
    for (size_t r = 0; r < p.regs.size(); ++r)
    {
        ev.regs[r].type = p.regs[r];
        if (!resuming)
            ev.regs[r].lone = column::spread;
    }
    const size_t start = resuming ? ev.resume_pc : 0;
    std::vector<mask> masks{all_rows(rows)};
    if (resuming)
        masks = ev.resume_masks;
    else
        ev.scratch.clear();
    ev.resume_prog = nullptr;
    ev.resume_pc = SIZE_MAX;
    // Waiting at instruction `pc`, row `row`: what to go on from.
    const auto park = [&](size_t pc, uint16_t row) {
        ev.resume_prog = &p;
        ev.resume_pc = pc;
        ev.resume_row = row;
        ev.resume_masks = masks;
    };
    eval_context cx = e.cx;
    cx.out = &ev.scratch;
    // A function that waits on the session calls this, which wakes the operator armed on it.
    e.host_wait->fired = false;
    e.host_wait->wake = nullptr;
    cx.ready = [slot = e.host_wait] {
        if (slot->wake)
            std::exchange(slot->wake, nullptr)();
        else
            slot->fired = true;
    };
    db_error err;
    std::vector<datum> args;
    std::vector<bool> anulls;
    std::vector<type_oid> atypes;
    for (size_t pc = start; pc < p.code.size(); ++pc)
    {
        // Within a turn too, so one slow function or sublink over a batch ends at its deadline.
        if (e.interrupted())
            return eval_status::error;
        const instruction& in = p.code[pc];
        const uint16_t first_row = resuming && pc == start ? ev.resume_row : 0;
        // A row-free step runs on the first row of its mask alone, and that row's value is copied below.
        uint16_t once_row = rows;
        const mask* mp = &masks.back();
        mask one;
        if (in.once && rows > 1 && first_row == 0)
            for (uint16_t i = 0; i < rows; ++i)
                if (on(masks.back(), i))
                {
                    once_row = i;
                    one = mask{};
                    set(one, once_row);
                    mp = &one;
                    break;
                }
        const mask& m = *mp;
        column& dst = ev.regs[in.a];
        cx.coll = in.coll;
        // A row-free operand held in one row: copied to the row this step runs on, or to every row it runs on.
        if (in.once)
        {
            const auto gather = [&](uint32_t r) {
                column& c = ev.regs[r];
                if (c.lone == column::spread || c.lone == once_row)
                    return;
                const datum v = c.values[c.lone];
                const bool null = c.null(c.lone);
                if (once_row < rows)
                {
                    c.values[once_row] = v;
                    c.set_null(once_row, null);
                }
                else
                {
                    fill_rows(c, v, null, m, rows, first_row);
                    c.lone = column::spread;
                }
            };
            if (in.op == opcode::call)
                for (const reg r : in.args)
                    gather(r);
            else if (in.op != opcode::constant && in.op != opcode::param && in.op != opcode::outer)
            {
                gather(in.b);
                if (in.op != opcode::cast && in.op != opcode::neg)
                    gather(in.c);
            }
        }
        switch (in.op)
        {
        case opcode::column:
        {
            copy_rows(dst, input->cols[in.b], m, rows, first_row);
            break;
        }
        case opcode::outer:
        case opcode::param:
        case opcode::constant:
        {
            datum v{};
            bool null = true;
            if (in.op == opcode::outer)
            {
                if (outer && in.b < outer->values.size())
                {
                    v = outer->values[in.b];
                    null = outer->nulls[in.b];
                }
            }
            else if (in.op == opcode::param)
            {
                if (in.b < e.params.values.size())
                {
                    v = e.params.values[in.b];
                    null = e.params.nulls[in.b];
                }
            }
            else
            {
                v = p.constants[in.b].first;
                null = p.constants[in.b].second;
            }
            fill_rows(dst, v, null, m, rows, first_row);
            break;
        }
        case opcode::call:
        {
            // A wait of the session (a sequence's next block): the batch is evaluated again once it may go on.
            atypes.clear();
            for (const reg a : in.args)
                atypes.push_back(p.regs[a].oid);
            if (in.d && !atypes.empty())
                atypes[0] = in.d;
            const bool variadic = in.c == 1 && !in.args.empty();
            const type_info* vt = variadic ? type_of(atypes.back()) : nullptr;
            const size_t fixed = variadic ? in.args.size() - 1 : in.args.size();
            bool failed = false;
            uint16_t at_row = 0;
            // A call of a few arguments and no domain to check: its arguments gathered on the stack per row.
            constexpr size_t few = 8;
            const func_info* fi = in.func->func;
            if (fi->batch && fi->strict && !variadic && fixed <= few && in.domains_to <= in.domains_from)
            {
                // A function with a batch form: rows with a NULL argument are NULL, the others go to it in one call.
                const datum* cols[few];
                for (size_t k = 0; k < fixed; ++k)
                    cols[k] = ev.regs[in.args[k]].values;
                uint16_t at[batch_rows];
                size_t n = 0;
                for (unsigned w = first_row >> 6u; w * 64u < rows; ++w)
                {
                    const uint64_t live = word_of(m, rows, first_row, w);
                    uint64_t nul = 0;
                    for (size_t k = 0; k < fixed; ++k)
                        nul |= ev.regs[in.args[k]].nulls[w];
                    dst.nulls[w] = (dst.nulls[w] & ~live) | (live & nul);
                    for (uint64_t b = live & ~nul; b; b &= b - 1)
                        at[n++] = static_cast<uint16_t>(w * 64u + static_cast<unsigned>(__builtin_ctzll(b)));
                }
                cx.types = atypes;
                if (n && !fi->batch(cx, std::span<const datum* const>(cols, fixed), at, n, dst.values, err))
                {
                    failed = true;
                    at_row = at[0];
                }
            }
            else if (!fi->fn && fi->routine && cx.host && !variadic && fixed <= few && in.domains_to <= in.domains_from)
            {
                // A function CREATE FUNCTION made: its calls over the batch handed to the session at once.
                const datum* cols[few];
                const uint64_t* cnulls[few];
                for (size_t k = 0; k < fixed; ++k)
                {
                    cols[k] = ev.regs[in.args[k]].values;
                    cnulls[k] = ev.regs[in.args[k]].nulls;
                }
                uint16_t at[batch_rows];
                size_t n = 0;
                for (unsigned w = first_row >> 6u; w * 64u < rows; ++w)
                {
                    const uint64_t live = word_of(m, rows, first_row, w);
                    uint64_t nul = 0;
                    if (fi->strict)
                        for (size_t k = 0; k < fixed; ++k)
                            nul |= cnulls[k][w];
                    dst.nulls[w] = (dst.nulls[w] & ~live) | (live & nul);
                    for (uint64_t b = live & ~nul; b; b &= b - 1)
                        at[n++] = static_cast<uint16_t>(w * 64u + static_cast<unsigned>(__builtin_ctzll(b)));
                }
                cx.types = atypes;
                size_t done = 0;
                if (n && !cx.host->call_routine_batch(*fi->routine, cx, std::span<const datum* const>(cols, fixed),
                                                      std::span<const uint64_t* const>(cnulls, fixed),
                                                      std::span<const uint16_t>(at, n), dst.values, dst.nulls, done, err))
                {
                    failed = true;
                    at_row = at[std::min(done, n - 1)];
                }
            }
            else if (!variadic && fixed <= few && in.domains_to <= in.domains_from)
            {
                const column* from[few];
                for (size_t k = 0; k < fixed; ++k)
                    from[k] = &ev.regs[in.args[k]];
                datum av[few];
                bool an[few];
                const std::span<const type_oid> ts(atypes);
                each(m, rows, first_row, [&](uint16_t i) {
                    if (failed)
                        return;
                    at_row = i;
                    for (size_t k = 0; k < fixed; ++k)
                    {
                        av[k] = from[k]->values[i];
                        an[k] = from[k]->null(i);
                    }
                    datum out{};
                    bool null = false;
                    if (!call_fn(in.func, std::span<const datum>(av, fixed), std::span<const bool>(an, fixed), ts, cx, out,
                                 null, err))
                    {
                        failed = true;
                        return;
                    }
                    dst.values[i] = out;
                    dst.set_null(i, null);
                });
            }
            else
            {
                each(m, rows, first_row, [&](uint16_t i) {
                    if (failed)
                        return;
                    at_row = i;
                    args.clear();
                    anulls.clear();
                    for (size_t k = 0; k < fixed; ++k)
                    {
                        args.push_back(ev.regs[in.args[k]].values[i]);
                        anulls.push_back(ev.regs[in.args[k]].null(i));
                    }
                    // VARIADIC arr: its elements in order (a NULL array gives NULL, but format() reads no arguments),
                    // their bytes in the batch's output arena, since a function may answer one of them as it is.
                    std::vector<type_oid> vtypes;
                    if (variadic)
                    {
                        const column& arr = ev.regs[in.args.back()];
                        if (arr.null(i) && in.func->func->name != "format")
                        {
                            dst.set_null(i, true);
                            return;
                        }
                        vtypes.assign(atypes.begin(), atypes.begin() + static_cast<std::ptrdiff_t>(fixed));
                        if (!arr.null(i))
                        {
                            array_value v;
                            array_read(arr.values[i].s, *cx.out, v);
                            for (size_t k = 0; k < v.items.size(); ++k)
                            {
                                args.push_back(v.items[k]);
                                anulls.push_back(v.nulls[k]);
                                vtypes.push_back(vt ? vt->element : types::text);
                            }
                        }
                    }
                    bool small[32];
                    std::unique_ptr<bool[]> large;
                    bool* nb = small;
                    if (anulls.size() > 32)
                    {
                        large.reset(new bool[anulls.size()]);
                        nb = large.get();
                    }
                    for (size_t k = 0; k < anulls.size(); ++k)
                        nb[k] = anulls[k];
                    datum out{};
                    bool null = false;
                    domain_set ds;
                    const domain_checker* was = cx.domains;
                    if (in.domains_to > in.domains_from)
                    {
                        ds.result = in.b;
                        ds.e = &e;
                        ds.rules = std::span<const std::shared_ptr<const domain_program>>(p.domains).subspan(
                            in.domains_from, in.domains_to - in.domains_from);
                        cx.domains = &ds;
                    }
                    const bool called = call_fn(in.func, args, std::span<const bool>(nb, anulls.size()),
                                                variadic ? std::span<const type_oid>(vtypes) : std::span<const type_oid>(atypes),
                                                cx, out, null, err);
                    cx.domains = was;
                    if (!called)
                    {
                        failed = true;
                        return;
                    }
                    dst.values[i] = out;
                    dst.set_null(i, null);
                });
            }
            if (failed)
            {
                if (err.sqlstate == "!wait")
                {
                    e.pending_host = true;
                    park(pc, at_row);
                    return eval_status::wait;
                }
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::cast:
        {
            const column& src = ev.regs[in.b];
            const type_oid from = p.regs[in.b].oid;
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                dst.set_null(i, src.null(i));
                if (src.null(i))
                    return;
                datum d = src.values[i];
                bool null = false;
                if (!cast_value(in, from, d, cx, err, &null))
                {
                    failed = true;
                    return;
                }
                dst.values[i] = null ? datum{} : d;
                dst.set_null(i, null);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::field_domains:
        {
            const column& src = ev.regs[in.b];
            domain_set ds;
            ds.e = &e;
            ds.rules = std::span<const std::shared_ptr<const domain_program>>(p.domains).subspan(
                in.domains_from, in.domains_to - in.domains_from);
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                dst.values[i] = src.values[i];
                dst.set_null(i, src.null(i));
                if (!failed && !src.null(i) && !check_field_domains(in.type, src.values[i], ds, err))
                    failed = true;
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::domain_check:
        {
            const column& src = ev.regs[in.b];
            each(m, rows, first_row, [&](uint16_t i) {
                dst.values[i] = src.values[i];
                dst.set_null(i, src.null(i));
            });
            if (!check_domain(*p.domains[in.c], src, m, rows, first_row, e))
                return eval_status::error;
            break;
        }
        case opcode::eq:
        case opcode::ne:
        case opcode::lt:
        case opcode::le:
        case opcode::gt:
        case opcode::ge:
        {
            const column &x = ev.regs[in.b], &y = ev.regs[in.c];
            const type_ref t{in.type.oid, in.type.typmod, in.coll};
            each(m, rows, first_row, [&](uint16_t i) {
                if (x.null(i) || y.null(i))
                    return put_bool(dst, i, -1);
                const int c = compare(t, x.values[i], y.values[i]);
                const bool r = in.op == opcode::eq ? c == 0 : in.op == opcode::ne ? c != 0 : in.op == opcode::lt ? c < 0
                             : in.op == opcode::le ? c <= 0 : in.op == opcode::gt ? c > 0 : c >= 0;
                put_bool(dst, i, r ? 1 : 0);
            });
            break;
        }
        case opcode::add:
        case opcode::sub:
        case opcode::mul:
        case opcode::div:
        case opcode::mod:
        case opcode::neg:
        {
            // The planner's typed arithmetic: the operator of the type, found once.
            const char* name = in.op == opcode::add ? "+" : in.op == opcode::sub || in.op == opcode::neg ? "-"
                             : in.op == opcode::mul ? "*" : in.op == opcode::div ? "/" : "%";
            resolved r;
            db_error re;
            const bool unary = in.op == opcode::neg;
            if (!resolve_operator(name, unary ? 0 : in.type.oid, in.type.oid, r, re))
            {
                e.fail(re);
                return eval_status::error;
            }
            const type_oid tt[2] = {in.type.oid, in.type.oid};
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                datum av[2] = {ev.regs[in.b].values[i], unary ? datum{} : ev.regs[in.c].values[i]};
                const bool an[2] = {ev.regs[in.b].null(i), unary ? false : ev.regs[in.c].null(i)};
                datum out{};
                bool null = false;
                const resolved* rp = &r;
                if (!call_fn(rp, std::span<const datum>(av, unary ? 1 : 2), std::span<const bool>(an, unary ? 1 : 2),
                             std::span<const type_oid>(tt, unary ? 1 : 2), cx, out, null, err))
                {
                    failed = true;
                    return;
                }
                dst.values[i] = out;
                dst.set_null(i, null);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::and_:
        case opcode::or_:
        {
            const column &x = ev.regs[in.b], &y = ev.regs[in.c];
            const bool is_and = in.op == opcode::and_;
            each(m, rows, first_row, [&](uint16_t i) {
                const int a = truth(x, i), b = truth(y, i);
                int r;
                if (is_and)
                    r = (a == 0 || b == 0) ? 0 : (a < 0 || b < 0) ? -1 : 1;
                else
                    r = (a == 1 || b == 1) ? 1 : (a < 0 || b < 0) ? -1 : 0;
                put_bool(dst, i, r);
            });
            break;
        }
        case opcode::not_:
        {
            const column& x = ev.regs[in.b];
            each(m, rows, first_row, [&](uint16_t i) {
                const int a = truth(x, i);
                put_bool(dst, i, a < 0 ? -1 : 1 - a);
            });
            break;
        }
        case opcode::is_null:
        case opcode::is_not_null:
        case opcode::is_true:
        case opcode::is_not_true:
        case opcode::is_false:
        case opcode::is_not_false:
        case opcode::is_unknown:
        case opcode::is_not_unknown:
        {
            const column& x = ev.regs[in.b];
            each(m, rows, first_row, [&](uint16_t i) {
                bool r = false;
                switch (in.op)
                {
                case opcode::is_null: r = x.null(i); break;
                case opcode::is_not_null: r = !x.null(i); break;
                case opcode::is_true: r = truth(x, i) == 1; break;
                case opcode::is_not_true: r = truth(x, i) != 1; break;
                case opcode::is_false: r = truth(x, i) == 0; break;
                case opcode::is_not_false: r = truth(x, i) != 0; break;
                case opcode::is_unknown: r = x.null(i); break;
                default: r = !x.null(i); break;
                }
                put_bool(dst, i, r ? 1 : 0);
            });
            break;
        }
        case opcode::is_distinct:
        case opcode::is_not_distinct:
        {
            const column &x = ev.regs[in.b], &y = ev.regs[in.c];
            const type_oid tt[2] = {p.regs[in.b].oid, p.regs[in.c].oid};
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                bool distinct;
                if (x.null(i) || y.null(i))
                    distinct = x.null(i) != y.null(i);
                else
                {
                    const datum av[2] = {x.values[i], y.values[i]};
                    const bool an[2] = {false, false};
                    datum out{};
                    bool null = false;
                    if (!call_fn(in.func, av, an, tt, cx, out, null, err))
                    {
                        failed = true;
                        return;
                    }
                    distinct = null || !out.b;
                }
                put_bool(dst, i, (in.op == opcode::is_distinct) == distinct ? 1 : 0);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::mask_true:
        case opcode::mask_not_true:
        case opcode::mask_null:
        {
            const column& x = ev.regs[in.a];
            mask n{};
            each(m, rows, first_row, [&](uint16_t i) {
                const bool keep = in.op == opcode::mask_true ? truth(x, i) == 1
                                : in.op == opcode::mask_not_true ? truth(x, i) != 1 : x.null(i);
                if (keep)
                    set(n, i);
            });
            masks.push_back(n);
            break;
        }
        case opcode::mask_pop:
            if (masks.size() > 1)
                masks.pop_back();
            break;
        case opcode::choose:
        case opcode::copy:
        {
            const column& src = ev.regs[in.b];
            each(m, rows, first_row, [&](uint16_t i) {
                dst.values[i] = src.values[i];
                dst.set_null(i, src.null(i));
            });
            break;
        }
        case opcode::in_list:
        {
            // = ANY (list), or <> ALL (list) with d 1: NULL where no item decides and one was NULL.
            const column& x = ev.regs[in.b];
            const bool all = in.d == 1;
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                if (x.null(i))
                    return put_bool(dst, i, -1);
                bool saw_null = false;
                int result = all ? 1 : 0;
                for (const reg r : in.args)
                {
                    const column& y = ev.regs[r];
                    if (y.null(i))
                    {
                        saw_null = true;
                        continue;
                    }
                    const datum av[2] = {x.values[i], y.values[i]};
                    const bool an[2] = {false, false};
                    const type_oid tt[2] = {p.regs[in.b].oid, p.regs[r].oid};
                    datum out{};
                    bool null = false;
                    if (!call_fn(in.func, av, an, tt, cx, out, null, err))
                    {
                        failed = true;
                        return;
                    }
                    if (null)
                    {
                        saw_null = true;
                        continue;
                    }
                    if (all && !out.b)
                    {
                        result = 0;
                        break;
                    }
                    if (!all && out.b)
                    {
                        result = 1;
                        break;
                    }
                }
                if (result == (all ? 1 : 0) && saw_null)
                    result = -1;
                put_bool(dst, i, result);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::any_op:
        case opcode::all_op:
        {
            const column &x = ev.regs[in.b], &arr = ev.regs[in.c];
            const bool all = in.op == opcode::all_op;
            const type_info* ai = type_of(p.regs[in.c].oid);
            const type_oid elem = ai ? ai->element : 0;
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                if (x.null(i) || arr.null(i))
                    return put_bool(dst, i, -1);
                arena a;
                array_value v;
                array_read(arr.values[i].s, a, v);
                bool saw_null = false;
                int result = all ? 1 : 0;
                for (size_t k = 0; k < v.items.size(); ++k)
                {
                    if (v.nulls[k])
                    {
                        saw_null = true;
                        continue;
                    }
                    const datum av[2] = {x.values[i], v.items[k]};
                    const bool an[2] = {false, false};
                    const type_oid tt[2] = {p.regs[in.b].oid, elem};
                    datum out{};
                    bool null = false;
                    if (!call_fn(in.func, av, an, tt, cx, out, null, err))
                    {
                        failed = true;
                        return;
                    }
                    if (null)
                        saw_null = true;
                    else if (all && !out.b)
                    {
                        result = 0;
                        break;
                    }
                    else if (!all && out.b)
                    {
                        result = 1;
                        break;
                    }
                }
                if (result == (all ? 1 : 0) && saw_null)
                    result = -1;
                put_bool(dst, i, result);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::record_field:
        {
            const column& base = ev.regs[in.b];
            each(m, rows, first_row, [&](uint16_t i) {
                arena a;
                record_value v;
                if (base.null(i) || !record_read(base.values[i].s, a, v) || in.c >= v.values.size() || v.nulls[in.c])
                    return dst.set_null(i, true);
                copy_value(in.type, v.values[in.c], ev.scratch, dst.values[i]);
                dst.set_null(i, false);
            });
            break;
        }
        case opcode::row_build:
        {
            each(m, rows, first_row, [&](uint16_t i) {
                record_value v;
                v.names = in.names;
                for (const reg r : in.args)
                {
                    v.types.push_back(p.regs[r]);
                    v.values.push_back(ev.regs[r].values[i]);
                    v.nulls.push_back(ev.regs[r].null(i));
                }
                dst.values[i].s = record_write(v, ev.scratch);
                dst.set_null(i, false);
            });
            break;
        }
        case opcode::array_build:
        {
            const type_info* ti = type_of(in.type.oid);
            const type_oid elem = ti ? ti->element : types::text;
            bool sub_arrays = false;
            for (const reg r : in.args)
            {
                const type_info* ri = type_of(p.regs[r].oid);
                sub_arrays = sub_arrays || (ri && ri->cat == category::array);
            }
            bool failed = false;
            each(m, rows, first_row, [&](uint16_t i) {
                if (failed)
                    return;
                array_value v;
                v.elem = elem;
                if (!sub_arrays)
                {
                    for (const reg r : in.args)
                    {
                        v.items.push_back(ev.regs[r].values[i]);
                        v.nulls.push_back(ev.regs[r].null(i));
                    }
                    if (!v.items.empty())
                    {
                        v.dims = {static_cast<int32_t>(v.items.size())};
                        v.lbounds = {1};
                    }
                }
                else
                {
                    // ARRAY[ARRAY[..], ..]: one dimension more, every part of the same shape (empty ones left out).
                    arena a;
                    std::vector<int32_t> shape;
                    int32_t parts = 0;
                    for (const reg r : in.args)
                    {
                        if (ev.regs[r].null(i))
                            continue;
                        array_value s;
                        array_read(ev.regs[r].values[i].s, a, s);
                        if (s.dims.empty())
                            continue;
                        if (parts && s.dims != shape)
                        {
                            err = db_error{"2202E", "multidimensional arrays must have array expressions with matching dimensions"};
                            failed = true;
                            return;
                        }
                        shape = s.dims;
                        ++parts;
                        for (size_t k = 0; k < s.items.size(); ++k)
                        {
                            datum c{};
                            if (!s.nulls[k])
                                copy_value(type_ref{elem, -1}, s.items[k], ev.scratch, c);
                            v.items.push_back(c);
                            v.nulls.push_back(s.nulls[k]);
                        }
                    }
                    if (parts)
                    {
                        v.dims.push_back(parts);
                        v.dims.insert(v.dims.end(), shape.begin(), shape.end());
                        v.lbounds.assign(v.dims.size(), 1);
                    }
                }
                datum d{};
                d.s = array_write(v, ev.scratch);
                dst.values[i] = d;
                dst.set_null(i, false);
            });
            if (failed)
            {
                e.fail(err);
                return eval_status::error;
            }
            break;
        }
        case opcode::subscript:
        {
            if (in.c == UINT32_MAX)
            {
                // Several subscripts or a slice: Postgres' array_get_element and array_get_slice over every dimension.
                const column& base = ev.regs[in.b];
                const size_t nsub = in.args.size() / 2;
                const type_oid elem = type_of(p.regs[in.b].oid) ? type_of(p.regs[in.b].oid)->element : 0;
                const auto bound_at = [&](reg r, uint16_t i) {
                    return p.regs[r].oid == types::int8 ? ev.regs[r].values[i].i64 : int64_t{ev.regs[r].values[i].i32};
                };
                each(m, rows, first_row, [&](uint16_t i) {
                    if (base.null(i))
                        return dst.set_null(i, true);
                    for (const reg r : in.args)
                        if (r != no_bound && ev.regs[r].null(i))
                            return dst.set_null(i, true);
                    arena a;
                    array_value v;
                    array_read(base.values[i].s, a, v);
                    const size_t ndim = v.dims.size();
                    const auto lb = [&](size_t k) { return int64_t{k < v.lbounds.size() ? v.lbounds[k] : 1}; };
                    if (in.d == 0)
                    {
                        // An element: one index per dimension, NULL out of range.
                        if (ndim != nsub)
                            return dst.set_null(i, true);
                        size_t at = 0;
                        for (size_t k = 0; k < ndim; ++k)
                        {
                            const int64_t x = bound_at(in.args[2 * k], i);
                            if (x < lb(k) || x >= lb(k) + v.dims[k])
                                return dst.set_null(i, true);
                            at = at * static_cast<size_t>(v.dims[k]) + static_cast<size_t>(x - lb(k));
                        }
                        if (v.nulls[at])
                            return dst.set_null(i, true);
                        copy_value(type_ref{elem, -1}, v.items[at], ev.scratch, dst.values[i]);
                        dst.set_null(i, false);
                        return;
                    }
                    // A slice: a single index n reads 1:n, a bound left out and a dimension not named the array's own.
                    array_value r;
                    r.elem = v.elem;
                    std::vector<int64_t> from(ndim), to(ndim);
                    bool empty = ndim == 0 || ndim < nsub;
                    for (size_t k = 0; k < ndim && !empty; ++k)
                    {
                        from[k] = lb(k);
                        to[k] = lb(k) + v.dims[k] - 1;
                        if (k < nsub)
                        {
                            const reg l = in.args[2 * k], h = in.args[2 * k + 1];
                            const bool sl = (in.d >> k) & 1u;
                            if (sl)
                            {
                                if (l != no_bound)
                                    from[k] = std::max(from[k], bound_at(l, i));
                                if (h != no_bound)
                                    to[k] = std::min(to[k], bound_at(h, i));
                            }
                            else
                            {
                                from[k] = std::max<int64_t>(from[k], 1);
                                to[k] = std::min(to[k], bound_at(l, i));
                            }
                        }
                        empty = from[k] > to[k];
                    }
                    if (!empty)
                    {
                        std::vector<int64_t> at(from);
                        for (;;)
                        {
                            size_t off = 0;
                            for (size_t k = 0; k < ndim; ++k)
                                off = off * static_cast<size_t>(v.dims[k]) + static_cast<size_t>(at[k] - lb(k));
                            r.items.push_back(v.items[off]);
                            r.nulls.push_back(v.nulls[off]);
                            size_t k = ndim;
                            while (k > 0 && ++at[k - 1] > to[k - 1])
                            {
                                at[k - 1] = from[k - 1];
                                --k;
                            }
                            if (k == 0)
                                break;
                        }
                        for (size_t k = 0; k < ndim; ++k)
                        {
                            r.dims.push_back(static_cast<int32_t>(to[k] - from[k] + 1));
                            r.lbounds.push_back(1);
                        }
                    }
                    dst.values[i].s = array_write(r, ev.scratch);
                    dst.set_null(i, false);
                });
                break;
            }
            const column &base = ev.regs[in.b], &lo = ev.regs[in.c];
            const type_oid bt = p.regs[in.b].oid;
            each(m, rows, first_row, [&](uint16_t i) {
                if (base.null(i) || lo.null(i))
                    return dst.set_null(i, true);
                if (bt == types::name)
                {
                    // name[k]: its byte at k of its 64, from 0; a byte past the text is the NUL padding.
                    const std::string_view v = base.values[i].s.view();
                    const int32_t k = lo.values[i].i32;
                    if (k < 0 || k >= 64)
                        return dst.set_null(i, true);
                    dst.values[i].s = ev.scratch.copy(static_cast<size_t>(k) < v.size() ? v.substr(static_cast<size_t>(k), 1)
                                                                                         : std::string_view());
                    dst.set_null(i, false);
                    return;
                }
                if (bt == types::point || bt == types::box)
                {
                    // point[k] a coordinate, box[k] a corner, from 0; past them NULL.
                    const int32_t k = lo.values[i].i32;
                    const std::string_view v = base.values[i].s.view();
                    const size_t w = bt == types::point ? sizeof(double) : 2 * sizeof(double);
                    if (k < 0 || k > 1 || v.size() < 2 * w)
                        return dst.set_null(i, true);
                    if (bt == types::point)
                        std::memcpy(&dst.values[i].f64, v.data() + k * w, w);
                    else
                        dst.values[i].s = ev.scratch.copy(v.substr(static_cast<size_t>(k) * w, w));
                    dst.set_null(i, false);
                    return;
                }
                if (bt == types::jsonb)
                {
                    // jsonb[k]: a member by text, an element by number.
                    json::jvalue v;
                    jsonb::read(base.values[i].s.view(), v);
                    const json::jvalue* r = nullptr;
                    const type_oid it = p.regs[in.c].oid;
                    if (it == types::text || it == types::varchar || it == types::unknown)
                    {
                        if (v.k == json::jvalue::kind::object)
                            for (const auto& [k, x] : v.members)
                                if (k == lo.values[i].s.view())
                                    r = &x;
                    }
                    else if (v.k == json::jvalue::kind::array)
                    {
                        int64_t k = it == types::int8 ? lo.values[i].i64 : lo.values[i].i32;
                        if (k < 0)
                            k += static_cast<int64_t>(v.items.size());
                        if (k >= 0 && k < static_cast<int64_t>(v.items.size()))
                            r = &v.items[static_cast<size_t>(k)];
                    }
                    if (!r)
                        return dst.set_null(i, true);
                    std::string s;
                    jsonb::write(*r, s);
                    dst.values[i].s = ev.scratch.own(std::move(s));
                    dst.set_null(i, false);
                    return;
                }
                arena a;
                array_value v;
                array_read(base.values[i].s, a, v);
                const int32_t lb = v.lbounds.empty() ? 1 : v.lbounds[0];
                const int32_t n = v.dims.empty() ? 0 : v.dims[0];
                const int64_t at = p.regs[in.c].oid == types::int8 ? lo.values[i].i64 : lo.values[i].i32;
                const type_oid elem = type_of(bt) ? type_of(bt)->element : 0;
                // One dimension: the element, NULL out of range.
                if (v.dims.size() != 1 || at < lb || at >= lb + n || v.nulls[static_cast<size_t>(at - lb)])
                    return dst.set_null(i, true);
                copy_value(type_ref{elem, -1}, v.items[static_cast<size_t>(at - lb)], ev.scratch, dst.values[i]);
                dst.set_null(i, false);
            });
            break;
        }
        case opcode::subplan_exists:
        case opcode::subplan_scalar:
        case opcode::subplan_any:
        case opcode::subplan_array:
        {
            bool waiting = false, failed = false;
            uint16_t wait_row = 0;
            each(m, rows, first_row, [&](uint16_t i) {
                if (waiting || failed)
                    return;
                wait_row = i;
                row_ref argrow;
                for (const reg r : in.args)
                {
                    argrow.values.push_back(ev.regs[r].values[i]);
                    argrow.nulls.push_back(ev.regs[r].null(i));
                }
                // A function's call of itself runs again at each depth, however alike its arguments.
                std::string key(reinterpret_cast<const char*>(&e.calls_deep), sizeof e.calls_deep);
                if (!in.args.empty())
                    key += key_of(argrow, p, in);
                const uint32_t level = in.d >> 8;
                if (e.pg_stack + level > pg_depth::budget || stack_short())
                {
                    err = db_error{"54001", "stack depth limit exceeded"};
                    err.hint = "Increase the configuration parameter \"max_stack_depth\" (currently 2048kB), after "
                               "ensuring the platform's stack depth limit is adequate.";
                    failed = true;
                    return;
                }
                auto& slot = e.sublinks[{&in, key}];
                if (!slot)
                {
                    slot = std::make_unique<sublink_run>();
                    for (size_t k = 0; k < argrow.values.size(); ++k)
                    {
                        datum c{};
                        if (!argrow.nulls[k])
                            copy_value(p.regs[in.args[k]], argrow.values[k], slot->a, c);
                        slot->outer.values.push_back(c);
                        slot->outer.nulls.push_back(argrow.nulls[k]);
                    }
                    slot->s = build(*e.p->subplans[in.b], e, &slot->outer);
                }
                sublink_run& s = *slot;
                // Rows enough to answer: one for EXISTS, two to see a scalar's second, all for ANY and ARRAY.
                const size_t enough = in.op == opcode::subplan_exists ? 1 : in.op == opcode::subplan_scalar ? 2 : SIZE_MAX;
                while (!s.done && s.values.size() < enough)
                {
                    const batch* b = nullptr;
                    ++e.calls_deep;
                    e.pg_stack += level;
                    const bool pulled = s.s.pull(b);
                    e.pg_stack -= level;
                    --e.calls_deep;
                    if (!pulled)
                    {
                        e.pending_sublink = &s;
                        waiting = true;
                        return;
                    }
                    if (e.failed())
                    {
                        failed = true;
                        return;
                    }
                    if (!b)
                    {
                        s.done = true;
                        break;
                    }
                    for (uint16_t r = 0; r < b->rows && s.values.size() < enough; ++r)
                    {
                        datum c{};
                        const bool null = b->cols.empty() || b->cols[0].null(r);
                        if (!null)
                            copy_value(b->cols[0].type, b->cols[0].values[r], s.a, c);
                        s.values.push_back(c);
                        s.nulls.push_back(null);
                    }
                }
                switch (in.op)
                {
                case opcode::subplan_exists: put_bool(dst, i, s.values.empty() ? 0 : 1); break;
                case opcode::subplan_scalar:
                    if (s.values.size() > 1)
                    {
                        err = db_error{"21000", "more than one row returned by a subquery used as an expression"};
                        failed = true;
                        return;
                    }
                    // A function returning void gives the NULL of it, whatever its body's last value.
                    if (s.values.empty() || s.nulls[0] || in.type.oid == void_type_oid)
                        dst.set_null(i, true);
                    else if (in.d & 2)
                    {
                        // A volatile function's call runs again for each row: its value leaves the run it came from.
                        copy_value(in.type, s.values[0], ev.scratch, dst.values[i]);
                        dst.set_null(i, false);
                    }
                    else
                    {
                        dst.values[i] = s.values[0];
                        dst.set_null(i, false);
                    }
                    break;
                case opcode::subplan_array:
                {
                    array_value v;
                    const type_info* ti = type_of(in.type.oid);
                    v.elem = ti ? ti->element : types::text;
                    v.items = s.values;
                    v.nulls = s.nulls;
                    if (!v.items.empty())
                    {
                        v.dims = {static_cast<int32_t>(v.items.size())};
                        v.lbounds = {1};
                    }
                    dst.values[i].s = array_write(v, ev.scratch);
                    dst.set_null(i, false);
                    break;
                }
                default:
                {
                    // x op ANY (sub), or ALL with d 1.
                    const column& x = ev.regs[in.c];
                    const bool all = in.d & 1;
                    if (x.null(i))
                    {
                        put_bool(dst, i, s.values.empty() ? (all ? 1 : 0) : -1);
                        break;
                    }
                    bool saw_null = false;
                    int result = all ? 1 : 0;
                    const type_oid tt[2] = {p.regs[in.c].oid, e.p->subplans[in.b]->out.empty() ? types::text
                                                                                                : e.p->subplans[in.b]->out[0].oid};
                    for (size_t k = 0; k < s.values.size(); ++k)
                    {
                        if (s.nulls[k])
                        {
                            saw_null = true;
                            continue;
                        }
                        const datum av[2] = {x.values[i], s.values[k]};
                        const bool an[2] = {false, false};
                        datum out{};
                        bool null = false;
                        if (!call_fn(in.func, av, an, tt, cx, out, null, err))
                        {
                            failed = true;
                            return;
                        }
                        if (null)
                            saw_null = true;
                        else if (all && !out.b)
                        {
                            result = 0;
                            break;
                        }
                        else if (!all && out.b)
                        {
                            result = 1;
                            break;
                        }
                    }
                    if (result == (all ? 1 : 0) && saw_null)
                        result = -1;
                    put_bool(dst, i, result);
                    break;
                }
                }
                // A sublink of a volatile function's run is run again for the next row.
                if (in.d & 2)
                    e.sublinks.erase({&in, key});
            });
            if (failed)
            {
                if (!err.sqlstate.empty())
                    e.fail(err);
                return eval_status::error;
            }
            if (waiting)
            {
                park(pc, wait_row);
                return eval_status::wait;
            }
            break;
        }
        case opcode::like:
        case opcode::ilike:
        case opcode::similar:
        case opcode::row_compare:
        case opcode::current_setting:
            e.fail("0A000", "this expression is not supported by the executor yet");
            return eval_status::error;
        }
        if (once_row < rows && !in.spread)
            dst.lone = once_row;
        else if (once_row < rows)
        {
            const datum v = dst.values[once_row];
            fill_rows(dst, v, dst.null(once_row), masks.back(), rows, static_cast<uint16_t>(once_row + 1));
        }
    }
    return eval_status::ok;
}

eval_status run_scalar(const program& p, const row_ref* outer, env& e, evaluator& ev, datum& out, bool& null)
{
    const eval_status s = run_program(p, nullptr, 1, outer, e, ev);
    if (s != eval_status::ok)
        return s;
    const column& c = ev.regs[p.result];
    null = c.null(0);
    out = c.values[0];
    return eval_status::ok;
}

}   // namespace socketley::sql::db::exec

namespace socketley::sql::db
{

bool fold_constant(program& p, const zone* tz, db_error* err)
{
    if (p.volatile_ || p.code.size() < 2)
        return false;
    const auto timely = [](type_oid t) {
        const type_info* i = type_of(t);
        return i && (i->cat == category::datetime || i->cat == category::timespan);
    };
    for (const instruction& i : p.code)
        switch (i.op)
        {
        case opcode::column:
        case opcode::outer:
        case opcode::param:
        case opcode::subplan_exists:
        case opcode::subplan_scalar:
        case opcode::subplan_any:
        case opcode::subplan_array:
        case opcode::current_setting:
        case opcode::domain_check:   // ALTER DOMAIN may change what a cached plan's value must pass
        case opcode::field_domains:
            return false;
        case opcode::call:
        case opcode::any_op:
        case opcode::all_op:
        case opcode::in_list:
            if (i.func && i.func->func &&
                (i.func->func->vol != volatility::immutable || i.func->func->agg || i.func->func->window ||
                 i.func->func->set_returning))
                return false;
            break;
        case opcode::cast:
            // No cast function is a length coercion alone (varchar(5) of varchar), which Postgres folds as well.
            if (i.cast ? timely(i.cast->from) || timely(i.cast->to) : timely(p.regs[i.b].oid) || timely(i.type.oid))
                return false;
            break;
        default:
            break;
        }
    arena a;
    exec::env e;
    e.cx.out = &a;
    e.cx.tz = tz;
    e.cx.xact_ts = 0;
    e.cx.session = 0;
    // A constant that computes longer than this is left to the run, where statement_timeout bounds it.
    static const std::function<uint64_t()> clock = [] {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                         std::chrono::steady_clock::now().time_since_epoch()).count());
    };
    e.cx.now_us = &clock;
    e.cx.deadline_us = clock() + 100000;
    exec::evaluator ev;
    datum d{};
    bool n = false;
    if (exec::run_scalar(p, nullptr, e, ev, d, n) != exec::eval_status::ok || e.failed())
    {
        // Only a data exception (class 22) is the value's own; what needs the session is left to the run.
        if (err && e.failed() && e.err.sqlstate.starts_with("22"))
            *err = e.err;
        return false;
    }
    program c;
    c.regs.push_back(p.type);
    c.constants.emplace_back(datum{}, n);
    if (!n)
        exec::copy_value(p.type, d, c.constant_values, c.constants[0].first);
    instruction i;
    i.op = opcode::constant;
    i.type = p.type;
    c.code.push_back(std::move(i));
    c.type = p.type;
    p = std::move(c);
    return true;
}

bool simple_program(const program& p)
{
    if (p.volatile_)
        return false;
    for (const instruction& i : p.code)
        switch (i.op)
        {
        case opcode::column:
        case opcode::subplan_exists:
        case opcode::subplan_scalar:
        case opcode::subplan_any:
        case opcode::subplan_array:
        case opcode::current_setting:
        case opcode::domain_check:
        case opcode::field_domains:
            return false;
        case opcode::call:
        case opcode::any_op:
        case opcode::all_op:
        case opcode::in_list:
            if (i.func && i.func->func &&
                (i.func->func->vol == volatility::volatile_ || i.func->func->agg || i.func->func->window ||
                 i.func->func->set_returning))
                return false;
            break;
        default:
            break;
        }
    return true;
}

struct simple_evaluator::state
{
    exec::env e;
    exec::evaluator ev;
};

simple_evaluator::simple_evaluator() : m(std::make_unique<state>()) {}
simple_evaluator::~simple_evaluator() = default;

bool simple_evaluator::eval(const program& p, std::span<const std::pair<datum, bool>> params, const eval_context& cx,
                            datum& out, bool& null, db_error& err)
{
    exec::env& e = m->e;
    e.cx = cx;
    e.err = {};
    e.opt.deadline_us = cx.deadline_us;
    if (cx.now_us)
    {
        e.opt.now_us = *cx.now_us;
        e.cx.now_us = &e.opt.now_us;
    }
    else
        e.opt.now_us = nullptr;
    e.params.values.clear();
    e.params.nulls.clear();
    for (const auto& [v, n] : params)
    {
        e.params.values.push_back(v);
        e.params.nulls.push_back(n);
    }
    if (exec::run_scalar(p, nullptr, e, m->ev, out, null) != exec::eval_status::ok || e.failed())
    {
        err = e.failed() ? std::move(e.err) : db_error{"XX000", "an expression waited outside a statement"};
        // A run that waited keeps its place: the next one starts over.
        m->ev.resume_prog = nullptr;
        m->ev.resume_pc = SIZE_MAX;
        return false;
    }
    // The registers' bytes are the evaluator's: the value's into the caller's arena.
    if (!null)
    {
        const datum v = out;
        exec::copy_value(p.type, v, *cx.out, out);
    }
    return true;
}

namespace
{

uint8_t int_width(type_oid t) { return t == types::int2 ? 2 : t == types::int4 ? 4 : t == types::int8 ? 8 : 0; }

// The kind of a built-in operator's function by its name: the registry names an operator's function as the operator.
uint8_t int_kind(std::string_view name)
{
    using K = uint8_t;
    return name == "+" ? K{1} : name == "-" ? K{2} : name == "*" ? K{3} : name == "=" ? K{4} : name == "<>" ? K{5}
         : name == "<" ? K{6} : name == "<=" ? K{7} : name == ">" ? K{8} : name == ">=" ? K{9} : K{0};
}

}   // namespace

std::unique_ptr<scalar_program> scalar_program::make(const program& p)
{
    if (p.volatile_ || p.regs.size() > max_regs || !p.domains.empty())
        return nullptr;
    auto s = std::unique_ptr<scalar_program>(new scalar_program);
    s->m_p = &p;
    s->m_ops.resize(p.code.size());
    s->m_types.resize(p.code.size());
    s->m_ints.resize(p.code.size());
    // An integer step of two registers whose widths are known; a compare's result is bool, arithmetic's an integer.
    const auto ints = [&](size_t pc, uint8_t k, reg a, reg b, type_oid result) {
        const uint8_t wa = int_width(p.regs[a].oid), wb = int_width(p.regs[b].oid);
        const uint8_t wt = k >= 4 ? uint8_t{1} : int_width(result);
        if (k && wa && wb && wt && (k >= 4 ? result == types::bool_ : true))
            s->m_ints[pc] = {static_cast<int_step::kind>(k), wa, wb, wt, static_cast<uint16_t>(a), static_cast<uint16_t>(b)};
    };
    unsigned depth = 0;
    for (size_t pc = 0; pc < p.code.size(); ++pc)
    {
        const instruction& in = p.code[pc];
        if (in.a >= p.regs.size() && in.op != opcode::mask_pop)
            return nullptr;
        switch (in.op)
        {
        case opcode::param:
        case opcode::outer:
        case opcode::constant:
        case opcode::and_:
        case opcode::or_:
        case opcode::not_:
        case opcode::is_null:
        case opcode::is_not_null:
        case opcode::is_true:
        case opcode::is_not_true:
        case opcode::is_false:
        case opcode::is_not_false:
        case opcode::is_unknown:
        case opcode::is_not_unknown:
        case opcode::choose:
        case opcode::copy:
            break;
        case opcode::eq:
        case opcode::ne:
        case opcode::lt:
        case opcode::le:
        case opcode::gt:
        case opcode::ge:
            if (in.b < p.regs.size() && in.c < p.regs.size())
            {
                const auto k = static_cast<uint8_t>(4 + static_cast<int>(in.op) - static_cast<int>(opcode::eq));
                ints(pc, k, static_cast<reg>(in.b), static_cast<reg>(in.c), types::bool_);
            }
            break;
        case opcode::cast:
            if (in.b >= p.regs.size())
                return nullptr;
            break;
        case opcode::mask_true:
        case opcode::mask_not_true:
        case opcode::mask_null:
            if (++depth > 62)
                return nullptr;
            break;
        case opcode::mask_pop:
            if (depth)
                --depth;
            break;
        case opcode::is_distinct:
        case opcode::is_not_distinct:
            // A routine may wait on the session, which only the batch evaluator parks for.
            if (!in.func || !in.func->func || !in.func->func->fn)
                return nullptr;
            s->m_types[pc] = {p.regs[in.b].oid, p.regs[in.c].oid};
            break;
        case opcode::call:
        {
            const func_info* fi = in.func ? in.func->func : nullptr;
            if (!fi || !fi->fn || (in.c == 1 && !in.args.empty()) || in.domains_to > in.domains_from || in.args.size() > 8 ||
                fi->vol == volatility::volatile_ || fi->agg || fi->window || fi->set_returning)
                return nullptr;
            auto& t = s->m_types[pc];
            for (const reg r : in.args)
                t.push_back(p.regs[r].oid);
            if (in.d && !t.empty())
                t[0] = in.d;
            else if (!fi->routine && in.args.size() == 2 && fi->args.size() == 2)
                ints(pc, int_kind(fi->name), in.args[0], in.args[1], fi->result);
            break;
        }
        case opcode::add:
        case opcode::sub:
        case opcode::mul:
        case opcode::div:
        case opcode::mod:
        case opcode::neg:
        {
            const char* name = in.op == opcode::add ? "+" : in.op == opcode::sub || in.op == opcode::neg ? "-"
                             : in.op == opcode::mul ? "*" : in.op == opcode::div ? "/" : "%";
            db_error re;
            if (!resolve_operator(name, in.op == opcode::neg ? 0 : in.type.oid, in.type.oid, s->m_ops[pc], re) ||
                !s->m_ops[pc].func || !s->m_ops[pc].func->fn)
                return nullptr;
            s->m_types[pc] = {in.type.oid, in.type.oid};
            if (in.op == opcode::add || in.op == opcode::sub || in.op == opcode::mul)
                if (const func_info* fi = s->m_ops[pc].func; !fi->routine && in.b < p.regs.size() && in.c < p.regs.size())
                    ints(pc, int_kind(fi->name), static_cast<reg>(in.b), static_cast<reg>(in.c), fi->result);
            break;
        }
        default:
            return nullptr;
        }
    }
    return s;
}

bool scalar_program::run(std::span<const std::pair<datum, bool>> params, const std::vector<datum>* outer_values,
                         const std::vector<bool>* outer_nulls, eval_context& cx, datum& out, bool& null,
                         db_error& err) const
{
    const program& p = *m_p;
    datum v[max_regs];
    bool n[max_regs];
    for (size_t r = 0; r < p.regs.size(); ++r)
        n[r] = true;
    // The mask stack for one row: bit k whether the row is on at depth k.
    uint64_t stack = 1;
    unsigned depth = 0;
    bool live = true;
    const auto truth = [&](reg r) { return n[r] ? -1 : v[r].b ? 1 : 0; };
    const auto put = [&](reg r, int t) {
        n[r] = t < 0;
        v[r] = datum{};
        v[r].b = t > 0;
    };
    const auto fail = [&]() {
        if (err.sqlstate == "!wait")
            err = db_error{"XX000", "an expression waited outside a statement"};
        return false;
    };
    for (size_t pc = 0; pc < p.code.size(); ++pc)
    {
        const instruction& in = p.code[pc];
        switch (in.op)
        {
        case opcode::mask_true:
        case opcode::mask_not_true:
        case opcode::mask_null:
        {
            const int t = truth(in.a);
            const bool keep = live && (in.op == opcode::mask_true ? t == 1 : in.op == opcode::mask_not_true ? t != 1 : t < 0);
            ++depth;
            stack = keep ? stack | (uint64_t{1} << depth) : stack & ~(uint64_t{1} << depth);
            live = keep;
            continue;
        }
        case opcode::mask_pop:
            if (depth)
                --depth;
            live = (stack >> depth) & 1;
            continue;
        default:
            break;
        }
        if (!live)
            continue;
        const reg a = in.a;
        if (const int_step is = m_ints[pc]; is.k != int_step::kind::none)
        {
            using K = int_step::kind;
            if (n[is.ra] || n[is.rb])
            {
                n[a] = true;
                v[a] = datum{};
                continue;
            }
            const auto get = [&](reg r, uint8_t w) -> int64_t { return w == 8 ? v[r].i64 : w == 4 ? v[r].i32 : v[r].i16; };
            const int64_t x = get(is.ra, is.wa), y = get(is.rb, is.wb);
            if (is.k >= K::eq)
            {
                const bool r = is.k == K::eq ? x == y : is.k == K::ne ? x != y : is.k == K::lt ? x < y
                             : is.k == K::le ? x <= y : is.k == K::gt ? x > y : x >= y;
                put(a, r ? 1 : 0);
                continue;
            }
            int64_t r = 0;
            const bool over = is.k == K::add ? __builtin_add_overflow(x, y, &r) : is.k == K::sub ? __builtin_sub_overflow(x, y, &r)
                                                                                 : __builtin_mul_overflow(x, y, &r);
            const int64_t lo = is.wt == 2 ? INT16_MIN : is.wt == 4 ? INT32_MIN : INT64_MIN;
            const int64_t hi = is.wt == 2 ? INT16_MAX : is.wt == 4 ? INT32_MAX : INT64_MAX;
            if (over || r < lo || r > hi)
            {
                err = db_error{"22003", is.wt == 2 ? "smallint out of range" : is.wt == 4 ? "integer out of range"
                                                                                       : "bigint out of range"};
                return false;
            }
            v[a] = datum{};
            if (is.wt == 8)
                v[a].i64 = r;
            else if (is.wt == 4)
                v[a].i32 = static_cast<int32_t>(r);
            else
                v[a].i16 = static_cast<int16_t>(r);
            n[a] = false;
            continue;
        }
        switch (in.op)
        {
        case opcode::param:
            n[a] = in.b >= params.size() || params[in.b].second;
            v[a] = n[a] ? datum{} : params[in.b].first;
            break;
        case opcode::outer:
            n[a] = !outer_values || in.b >= outer_values->size() || (*outer_nulls)[in.b];
            v[a] = n[a] ? datum{} : (*outer_values)[in.b];
            break;
        case opcode::constant:
            v[a] = p.constants[in.b].first;
            n[a] = p.constants[in.b].second;
            break;
        case opcode::call:
        {
            datum av[8];
            bool an[8];
            const size_t k = in.args.size();
            for (size_t i = 0; i < k; ++i)
            {
                av[i] = v[in.args[i]];
                an[i] = n[in.args[i]];
            }
            cx.coll = in.coll;
            datum r{};
            bool rn = false;
            if (!exec::call_fn(in.func, std::span<const datum>(av, k), std::span<const bool>(an, k), m_types[pc], cx, r,
                               rn, err))
                return fail();
            v[a] = r;
            n[a] = rn;
            break;
        }
        case opcode::cast:
        {
            if (n[in.b])
            {
                n[a] = true;
                break;
            }
            datum d = v[in.b];
            bool rn = false;
            cx.coll = in.coll;
            if (!exec::cast_value(in, p.regs[in.b].oid, d, cx, err, &rn))
                return fail();
            v[a] = rn ? datum{} : d;
            n[a] = rn;
            break;
        }
        case opcode::eq:
        case opcode::ne:
        case opcode::lt:
        case opcode::le:
        case opcode::gt:
        case opcode::ge:
        {
            if (n[in.b] || n[in.c])
            {
                put(a, -1);
                break;
            }
            const int c = compare(type_ref{in.type.oid, in.type.typmod, in.coll}, v[in.b], v[in.c]);
            const bool r = in.op == opcode::eq ? c == 0 : in.op == opcode::ne ? c != 0 : in.op == opcode::lt ? c < 0
                         : in.op == opcode::le ? c <= 0 : in.op == opcode::gt ? c > 0 : c >= 0;
            put(a, r ? 1 : 0);
            break;
        }
        case opcode::add:
        case opcode::sub:
        case opcode::mul:
        case opcode::div:
        case opcode::mod:
        case opcode::neg:
        {
            const bool unary = in.op == opcode::neg;
            const datum av[2] = {v[in.b], unary ? datum{} : v[in.c]};
            const bool an[2] = {n[in.b], unary ? false : n[in.c]};
            datum r{};
            bool rn = false;
            const size_t k = unary ? 1 : 2;
            if (!exec::call_fn(&m_ops[pc], std::span<const datum>(av, k), std::span<const bool>(an, k),
                               std::span<const type_oid>(m_types[pc].data(), k), cx, r, rn, err))
                return fail();
            v[a] = r;
            n[a] = rn;
            break;
        }
        case opcode::and_:
        case opcode::or_:
        {
            const int x = truth(in.b), y = truth(in.c);
            if (in.op == opcode::and_)
                put(a, (x == 0 || y == 0) ? 0 : (x < 0 || y < 0) ? -1 : 1);
            else
                put(a, (x == 1 || y == 1) ? 1 : (x < 0 || y < 0) ? -1 : 0);
            break;
        }
        case opcode::not_:
        {
            const int x = truth(in.b);
            put(a, x < 0 ? -1 : 1 - x);
            break;
        }
        case opcode::is_null:
        case opcode::is_unknown:
            put(a, n[in.b] ? 1 : 0);
            break;
        case opcode::is_not_null:
        case opcode::is_not_unknown:
            put(a, n[in.b] ? 0 : 1);
            break;
        case opcode::is_true:
            put(a, truth(in.b) == 1 ? 1 : 0);
            break;
        case opcode::is_not_true:
            put(a, truth(in.b) != 1 ? 1 : 0);
            break;
        case opcode::is_false:
            put(a, truth(in.b) == 0 ? 1 : 0);
            break;
        case opcode::is_not_false:
            put(a, truth(in.b) != 0 ? 1 : 0);
            break;
        case opcode::is_distinct:
        case opcode::is_not_distinct:
        {
            bool distinct;
            if (n[in.b] || n[in.c])
                distinct = n[in.b] != n[in.c];
            else
            {
                const datum av[2] = {v[in.b], v[in.c]};
                const bool an[2] = {false, false};
                datum r{};
                bool rn = false;
                if (!exec::call_fn(in.func, av, an, m_types[pc], cx, r, rn, err))
                    return fail();
                distinct = rn || !r.b;
            }
            put(a, (in.op == opcode::is_distinct) == distinct ? 1 : 0);
            break;
        }
        default:   // choose, copy
            v[a] = v[in.b];
            n[a] = n[in.b];
            break;
        }
    }
    out = v[p.result];
    null = n[p.result];
    return true;
}

void mark_row_free(program& p)
{
    if (p.code.size() < 2)
        return;
    // A register is row-free when one step alone names it in `a` and that step is: CASE's merges and the mask steps
    // that read a CASE's test name theirs too, so a register a mask step reads is never kept in one row.
    std::vector<uint8_t> writes(p.regs.size(), 0);
    for (const instruction& i : p.code)
        if (i.a < writes.size() && writes[i.a] < 2)
            ++writes[i.a];
    std::vector<bool> free(p.regs.size(), false);
    const auto is_free = [&](reg r) { return r < free.size() && free[r]; };
    for (instruction& i : p.code)
    {
        bool f = false;
        switch (i.op)
        {
        case opcode::constant:
        case opcode::param:
        case opcode::outer:
            i.once = f = true;
            break;
        case opcode::call:
            f = i.func && i.func->func && i.func->func->vol != volatility::volatile_ && !i.func->func->agg &&
                !i.func->func->window && !i.func->func->set_returning;
            for (const reg r : i.args)
                f = f && is_free(r);
            i.once = f;
            break;
        case opcode::cast:
        case opcode::neg:
            i.once = f = is_free(i.b);
            break;
        case opcode::eq: case opcode::ne: case opcode::lt: case opcode::le: case opcode::gt: case opcode::ge:
        case opcode::add: case opcode::sub: case opcode::mul: case opcode::div: case opcode::mod:
        case opcode::is_distinct: case opcode::is_not_distinct:
            i.once = f = is_free(i.b) && is_free(i.c);
            break;
        default:
            break;
        }
        if (i.a < free.size())
            free[i.a] = f && writes[i.a] == 1;
    }
    // Where every reader is row-free, the value stays in its one row: each reader copies it to the row it runs on.
    std::vector<bool> read(p.regs.size(), false);
    const auto note = [&](uint32_t r) {
        if (r < read.size())
            read[r] = true;
    };
    for (const instruction& i : p.code)
        if (!i.once)
        {
            note(i.b);
            note(i.c);
            note(i.d);
            for (const reg r : i.args)
                note(r);
        }
    note(p.result);
    for (instruction& i : p.code)
        if (i.once)
            i.spread = i.a >= read.size() || read[i.a] || writes[i.a] != 1;
}

}   // namespace socketley::sql::db
