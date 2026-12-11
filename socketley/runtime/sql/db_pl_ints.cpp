#include "db_pl_ints.h"

#include <climits>

namespace socketley::sql::db
{

namespace
{

uint8_t width_of(type_oid t) { return t == types::int2 ? 2 : t == types::int4 ? 4 : t == types::int8 ? 8 : 0; }

// A built-in integer operator by its function's name, as the registry names an operator's function.
int arith_of(std::string_view name)
{
    return name == "+" ? 1 : name == "-" ? 2 : name == "*" ? 3 : name == "/" ? 4 : name == "%" ? 5 : 0;
}

int compare_of(std::string_view name)
{
    return name == "=" ? 1 : name == "<>" ? 2 : name == "<" ? 3 : name == "<=" ? 4 : name == ">" ? 5 : name == ">=" ? 6 : 0;
}

const char* range_error(uint8_t w)
{
    return w == 2 ? "smallint out of range" : w == 4 ? "integer out of range" : "bigint out of range";
}

constexpr int64_t lo_of[9] = {0, 0, INT16_MIN, 0, INT32_MIN, 0, 0, 0, INT64_MIN};
constexpr int64_t hi_of[9] = {0, 0, INT16_MAX, 0, INT32_MAX, 0, 0, 0, INT64_MAX};

}   // namespace

uint16_t pl_ints::slot_reg(uint32_t slot)
{
    if (slot >= m_widths.size() || !m_widths[slot])
        return none;
    if (m_reg[slot] == none)
    {
        m_reg[slot] = static_cast<uint16_t>(m_x.size());
        m_x.push_back(0);
        m_null.push_back(1);
        m_width.push_back(m_widths[slot]);
        m_slots.push_back(slot);
    }
    return m_reg[slot];
}

bool pl_ints::emit(const program& p, int16_t s, uint16_t& result, uint8_t& width)
{
    if (p.volatile_ || !p.domains.empty() || p.regs.size() > temps || p.result >= p.regs.size())
        return false;
    // A register one step alone writes, a parameter's or a constant's, is the variable's or the constant's own.
    std::vector<uint8_t> writes(p.regs.size(), 0);
    for (const instruction& in : p.code)
        if (in.a < p.regs.size() && writes[in.a] < 2)
            ++writes[in.a];
    std::vector<uint16_t> map(p.regs.size());
    for (size_t r = 0; r < p.regs.size(); ++r)
        map[r] = static_cast<uint16_t>(r);
    const auto w = [&](uint32_t r) { return r < p.regs.size() ? width_of(p.regs[r].oid) : uint8_t{0}; };
    const auto push = [&](op o, uint8_t wd, uint32_t a, uint32_t b, uint32_t c) {
        m_code.push_back({o, wd, map[a], static_cast<uint16_t>(b == none ? none : map[b]),
                          static_cast<uint16_t>(c == none ? none : map[c]), s, 0});
    };
    for (const instruction& in : p.code)
    {
        if (in.a >= p.regs.size())
            return false;
        const uint32_t a = in.a;
        switch (in.op)
        {
        case opcode::param:
        case opcode::outer:
        {
            const uint16_t r = in.op == m_reads ? slot_reg(in.b) : none;
            if (r == none || w(a) != m_widths[in.b])
                return false;
            if (writes[a] == 1)
                map[a] = r;
            else
                m_code.push_back({op::mov, 0, map[a], r, none, s, 0});
            break;
        }
        case opcode::constant:
        {
            if (in.b >= p.constants.size() || !w(a))
                return false;
            const auto& [v, n] = p.constants[in.b];
            const uint16_t r = static_cast<uint16_t>(m_x.size());
            m_x.push_back(n ? 0 : w(a) == 2 ? v.i16 : w(a) == 4 ? v.i32 : v.i64);
            m_null.push_back(n ? 1 : 0);
            m_width.push_back(w(a));
            if (writes[a] == 1)
                map[a] = r;
            else
                m_code.push_back({op::mov, 0, map[a], r, none, s, 0});
            break;
        }
        case opcode::copy:
        case opcode::choose:
            if (!w(a) || w(in.b) != w(a))
                return false;
            push(op::mov, 0, a, in.b, none);
            break;
        case opcode::cast:
            if (!w(a) || !w(in.b))
                return false;
            push(w(a) >= w(in.b) ? op::mov : op::cast, w(a), a, in.b, none);
            break;
        case opcode::is_null:
        case opcode::is_not_null:
            if (p.regs[a].oid != types::bool_ || !w(in.b))
                return false;
            push(in.op == opcode::is_null ? op::is_null : op::is_not_null, 0, a, in.b, none);
            break;
        case opcode::eq:
        case opcode::ne:
        case opcode::lt:
        case opcode::le:
        case opcode::gt:
        case opcode::ge:
            if (p.regs[a].oid != types::bool_ || !w(in.b) || !w(in.c))
                return false;
            push(static_cast<op>(static_cast<int>(op::eq) + static_cast<int>(in.op) - static_cast<int>(opcode::eq)), 0, a,
                 in.b, in.c);
            break;
        case opcode::add:
        case opcode::sub:
        case opcode::mul:
        case opcode::div:
        case opcode::mod:
        case opcode::neg:
        {
            const bool unary = in.op == opcode::neg;
            const char* name = in.op == opcode::add ? "+" : in.op == opcode::sub || unary ? "-" : in.op == opcode::mul ? "*"
                             : in.op == opcode::div ? "/" : "%";
            resolved rs;
            db_error re;
            if (!resolve_operator(name, unary ? 0 : in.type.oid, in.type.oid, rs, re) || !rs.func || rs.func->routine ||
                !rs.func->fn || !w(a) || width_of(rs.func->result) != w(a) || !w(in.b) || (!unary && !w(in.c)))
                return false;
            const op o = unary ? op::neg : static_cast<op>(static_cast<int>(op::add) + static_cast<int>(in.op) -
                                                           static_cast<int>(opcode::add));
            push(o, w(a), a, in.b, unary ? none : in.c);
            break;
        }
        case opcode::call:
        {
            const func_info* fi = in.func ? in.func->func : nullptr;
            if (!fi || fi->routine || !fi->fn || in.args.size() != 2 || fi->args.size() != 2 || in.d || in.c == 1 ||
                in.domains_to > in.domains_from || !w(in.args[0]) || !w(in.args[1]))
                return false;
            if (const int k = arith_of(fi->name); k && w(a) && width_of(fi->result) == w(a))
                push(static_cast<op>(static_cast<int>(op::add) + k - 1), w(a), a, in.args[0], in.args[1]);
            else if (const int c = compare_of(fi->name); c && fi->result == types::bool_ && p.regs[a].oid == types::bool_)
                push(static_cast<op>(static_cast<int>(op::eq) + c - 1), 0, a, in.args[0], in.args[1]);
            else
                return false;
            break;
        }
        default:
            return false;
        }
    }
    result = map[p.result];
    width = p.type.oid == types::bool_ ? uint8_t{1} : width_of(p.type.oid);
    return width != 0;
}

std::unique_ptr<pl_ints> pl_ints::make(std::span<const stmt> body, const program* cond, std::span<const uint8_t> widths,
                                       int64_t loop_slot, opcode reads, bool plain)
{
    if (body.size() > 30000)
        return nullptr;
    auto k = std::unique_ptr<pl_ints>(new pl_ints);
    k->m_widths = widths;
    k->m_reads = reads;
    k->m_plain = plain && !cond && loop_slot < 0;
    if (!k->m_plain && !cond && loop_slot < 0)
        return nullptr;
    k->m_reg.assign(widths.size(), none);
    k->m_x.assign(temps, 0);
    k->m_null.assign(temps, 1);
    k->m_width.assign(temps, 0);
    if (loop_slot >= 0)
    {
        k->m_loop = k->slot_reg(static_cast<uint32_t>(loop_slot));
        if (k->m_loop == none || k->m_width[k->m_loop] != 4)
            return nullptr;
    }
    uint16_t r = 0;
    uint8_t rw = 0;
    if (cond)
    {
        k->m_while = true;
        if (!k->emit(*cond, -1, r, rw) || rw != 1)
            return nullptr;
        k->m_code.push_back({op::wtest, 0, r, none, none, -1, 0});
    }
    std::vector<uint32_t> start(body.size() + 1);
    std::vector<size_t> fix;
    std::vector<uint16_t> written;
    for (size_t i = 0; i < body.size(); ++i)
    {
        const stmt& st = body[i];
        const auto s = static_cast<int16_t>(i);
        start[i] = static_cast<uint32_t>(k->m_code.size());
        if (st.prog && !k->emit(*st.prog, s, r, rw))
            return nullptr;
        switch (st.k)
        {
        case stmt::kind::assign:
        {
            const uint16_t to = k->slot_reg(st.to);
            if (!st.prog || to == none || to == k->m_loop || rw != k->m_width[to])
                return nullptr;
            written.push_back(to);
            // The value's last step writes the variable itself where no NOT NULL is to be checked first.
            ins* last = k->m_code.size() > start[i] ? &k->m_code.back() : nullptr;
            if (!st.not_null && last && last->a == r && r < temps &&
                (last->o == op::mov || last->o == op::cast || (last->o >= op::add && last->o <= op::neg)))
            {
                last->a = to;
                break;
            }
            k->m_code.push_back({op::assign, uint8_t{st.not_null}, to, r, none, s, 0});
            break;
        }
        case stmt::kind::test:
        case stmt::kind::jump:
            if (st.k == stmt::kind::test && (!st.prog || rw != 1))
                return nullptr;
            if (st.to > body.size())
                return nullptr;
            fix.push_back(k->m_code.size());
            k->m_code.push_back({st.k == stmt::kind::test ? op::test : op::jump, 0, r, none, none, s, st.to});
            break;
        default:
            if (st.prog && rw != 1)
                return nullptr;
            k->m_code.push_back({st.k == stmt::kind::exit_ ? op::exit_ : op::continue_, 0, st.prog ? r : none, none, none,
                                 s, 0});
            break;
        }
    }
    start[body.size()] = static_cast<uint32_t>(k->m_code.size());
    for (const size_t f : fix)
        k->m_code[f].to = start[k->m_code[f].to];
    k->m_widths = {};
    k->m_written.assign(k->m_x.size(), 0);
    for (const uint16_t w : written)
        k->m_written[w] = 1;
    return k;
}

bool pl_ints::writes(uint32_t slot) const
{
    return slot < m_reg.size() && m_reg[slot] != none && (m_written[m_reg[slot]] || m_reg[slot] == m_loop);
}

void pl_ints::load(uint32_t slot, const datum& v, bool null)
{
    const uint16_t r = m_reg[slot];
    const uint8_t w = m_width[r];
    m_null[r] = null;
    m_x[r] = null ? 0 : w == 2 ? v.i16 : w == 4 ? v.i32 : v.i64;
}

void pl_ints::store(uint32_t slot, datum& v, bool& null) const
{
    const uint16_t r = m_reg[slot];
    const uint8_t w = m_width[r];
    v = datum{};
    null = m_null[r];
    if (null)
        return;
    if (w == 2)
        v.i16 = static_cast<int16_t>(m_x[r]);
    else if (w == 4)
        v.i32 = static_cast<int32_t>(m_x[r]);
    else
        v.i64 = m_x[r];
}

pl_ints::stop pl_ints::run(uint32_t turns, int64_t& i, int64_t upper, int64_t step, bool reverse, uint32_t& ran,
                           db_error& err, int32_t& at)
{
    int64_t* const x = m_x.data();
    int64_t* const nul = m_null.data();
    const ins* const code = m_code.data();
    const uint32_t n = static_cast<uint32_t>(m_code.size());
    // The loop's state in locals, the caller's references set once on the way out.
    const bool counted = !m_while && !m_plain;
    const uint16_t loop = m_loop;
    int64_t iv = i;
    uint32_t r_ran = 0;
    struct out
    {
        int64_t& i;
        uint32_t& ran;
        const int64_t& iv;
        const uint32_t& r;
        ~out()
        {
            i = iv;
            ran = r;
        }
    } back{i, ran, iv, r_ran};
    const auto fail = [&](const ins& in, const char* state, const char* message) {
        err = db_error{state, message};
        at = in.s;
        return stop::error;
    };
    while (r_ran < turns)
    {
        if (counted)
        {
            if (reverse ? iv < upper : iv > upper)
                return stop::done;
            x[loop] = iv;
            nul[loop] = 0;
        }
        ++r_ran;
        for (uint32_t pc = 0; pc < n;)
        {
            const ins in = code[pc++];
            switch (in.o)
            {
            case op::mov:
                x[in.a] = x[in.b];
                nul[in.a] = nul[in.b];
                break;
            case op::add:
            case op::sub:
            case op::mul:
            {
                if (nul[in.b] | nul[in.c])
                {
                    nul[in.a] = 1;
                    break;
                }
                int64_t r;
                const bool over = in.o == op::add   ? __builtin_add_overflow(x[in.b], x[in.c], &r)
                                  : in.o == op::sub ? __builtin_sub_overflow(x[in.b], x[in.c], &r)
                                                    : __builtin_mul_overflow(x[in.b], x[in.c], &r);
                if (over || r < lo_of[in.w] || r > hi_of[in.w])
                    return fail(in, "22003", range_error(in.w));
                x[in.a] = r;
                nul[in.a] = 0;
                break;
            }
            case op::div:
            case op::mod:
            {
                if (nul[in.b] | nul[in.c])
                {
                    nul[in.a] = 1;
                    break;
                }
                const int64_t y = x[in.c];
                if (y == 0)
                    return fail(in, "22012", "division by zero");
                // y = -1 by itself: -x for the quotient, which only the least value overflows; 0 for the remainder.
                int64_t r = 0;
                if (y == -1)
                {
                    if (in.o == op::div && __builtin_sub_overflow(int64_t{0}, x[in.b], &r))
                        return fail(in, "22003", range_error(in.w));
                }
                else
                    r = in.o == op::div ? x[in.b] / y : x[in.b] % y;
                if (r < lo_of[in.w] || r > hi_of[in.w])
                    return fail(in, "22003", range_error(in.w));
                x[in.a] = r;
                nul[in.a] = 0;
                break;
            }
            case op::neg:
            {
                if (nul[in.b])
                {
                    nul[in.a] = 1;
                    break;
                }
                int64_t r;
                if (__builtin_sub_overflow(int64_t{0}, x[in.b], &r) || r < lo_of[in.w] || r > hi_of[in.w])
                    return fail(in, "22003", range_error(in.w));
                x[in.a] = r;
                nul[in.a] = 0;
                break;
            }
            case op::eq:
            case op::ne:
            case op::lt:
            case op::le:
            case op::gt:
            case op::ge:
            {
                if (nul[in.b] | nul[in.c])
                {
                    nul[in.a] = 1;
                    break;
                }
                const int64_t p = x[in.b], q = x[in.c];
                x[in.a] = in.o == op::eq ? p == q : in.o == op::ne ? p != q : in.o == op::lt ? p < q
                        : in.o == op::le ? p <= q : in.o == op::gt ? p > q : p >= q;
                nul[in.a] = 0;
                break;
            }
            case op::cast:
                if (!nul[in.b] && (x[in.b] < lo_of[in.w] || x[in.b] > hi_of[in.w]))
                    return fail(in, "22003", range_error(in.w));
                x[in.a] = x[in.b];
                nul[in.a] = nul[in.b];
                break;
            case op::is_null:
            case op::is_not_null:
                x[in.a] = (nul[in.b] != 0) == (in.o == op::is_null);
                nul[in.a] = 0;
                break;
            case op::assign:
                if (nul[in.b] && in.w)
                {
                    at = in.s;
                    return stop::not_null;
                }
                x[in.a] = x[in.b];
                nul[in.a] = nul[in.b];
                break;
            case op::test:
                if (nul[in.a] || !x[in.a])
                    pc = in.to;
                break;
            case op::jump:
                pc = in.to;
                break;
            case op::exit_:
            case op::continue_:
                if (in.a != none && (nul[in.a] || !x[in.a]))
                    break;
                if (in.o == op::exit_)
                    return stop::exit;
                pc = n;
                break;
            case op::wtest:
                if (nul[in.a] || !x[in.a])
                {
                    --r_ran;
                    return stop::done;
                }
                break;
            }
        }
        if (counted)
        {
            if (reverse ? iv - step < INT32_MIN : iv + step > INT32_MAX)
                return stop::done;
            iv += reverse ? -step : step;
        }
    }
    return stop::turns;
}

}   // namespace socketley::sql::db
