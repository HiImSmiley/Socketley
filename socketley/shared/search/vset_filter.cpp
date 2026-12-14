#include "vset_filter.h"

#include <cmath>
#include <cstdlib>
#include <cstring>

namespace socketley::search
{

namespace
{

enum op_code : uint8_t
{
    o_open,
    o_close,
    o_not,
    o_pow,
    o_mul,
    o_div,
    o_mod,
    o_add,
    o_sub,
    o_gt,
    o_ge,
    o_lt,
    o_le,
    o_eq,
    o_ne,
    o_in,
    o_and,
    o_or,
};

struct op_word
{
    std::string_view word;
    op_code code;
};

// Every spelling of an operator; the longest one a run of letters and symbols starts with is taken.
constexpr op_word op_words[] = {
    {"(", o_open}, {")", o_close}, {"!", o_not},  {"not", o_not}, {"**", o_pow}, {"*", o_mul}, {"/", o_div},
    {"%", o_mod},  {"+", o_add},   {"-", o_sub},  {">", o_gt},    {">=", o_ge},  {"<", o_lt},  {"<=", o_le},
    {"==", o_eq},  {"!=", o_ne},   {"in", o_in},  {"and", o_and}, {"&&", o_and}, {"or", o_or}, {"||", o_or},
};

int precedence(uint8_t op)
{
    switch (op)
    {
        case o_open:
        case o_close: return 7;
        case o_not: return 6;
        case o_pow: return 5;
        case o_mul:
        case o_div:
        case o_mod: return 4;
        case o_add:
        case o_sub: return 3;
        case o_and: return 1;
        case o_or: return 0;
        default: return 2;
    }
}

int arity(uint8_t op)
{
    if (op == o_open || op == o_close) return 0;
    return op == o_not ? 1 : 2;
}

// The C locale's classes, which the reference's parser tests bytes with: none above 127.
bool c_space(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
bool c_digit(char c) { return c >= '0' && c <= '9'; }
bool c_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool op_char(char c) { return c != 0 && std::strchr("+-*%/!()<>=|&", c) != nullptr; }
// A byte a field name may hold; the end of the text counts as one, so a lone "." is a selector of no name.
bool sel_char(const char* p, const char* end)
{
    if (p >= end) return true;
    return c_alpha(*p) || c_digit(*p) || *p == '_' || *p == '-';
}

// strtod over the whole of `s` (at most 255 bytes, as the reference's buffer holds), false when bytes are left.
bool whole_double(const char* s, size_t n, double& v)
{
    char buf[256];
    std::memcpy(buf, s, n);
    buf[n] = 0;
    char* e = nullptr;
    v = std::strtod(buf, &e);
    return *e == 0;
}

// A number literal: digits, '.', 'e', 'E' and a leading '-', read whole or refused.
bool parse_number(const char*& p, const char* end, vset_filter::val& out)
{
    char buf[256];
    size_t n = 0;
    while (p < end && (c_digit(*p) || *p == '.' || *p == 'e' || *p == 'E' || (n == 0 && *p == '-')))
    {
        if (n >= sizeof buf - 1) return false;
        buf[n++] = *p++;
    }
    out = {};
    out.k = vset_filter::vk::num;
    return whole_double(buf, n, out.n);
}

// A quoted string: its bytes as written, escapes left in, as the reference compares them.
bool parse_string(const char*& p, const char* end, vset_filter::val& out)
{
    const char quote = *p++;
    const char* start = p;
    while (p < end)
    {
        if (*p == '\\' && p + 1 < end)
        {
            p += 2;
            continue;
        }
        if (*p == quote)
        {
            out = {};
            out.k = vset_filter::vk::str;
            out.p = start;
            out.len = static_cast<size_t>(p - start);
            ++p;
            return true;
        }
        ++p;
    }
    return false;
}

}   // namespace

std::unique_ptr<vset_filter> vset_filter::compile(std::string_view text, size_t& err_at)
{
    auto f = std::unique_ptr<vset_filter>(new vset_filter);
    const size_t nul = text.find('\0');
    f->m_text.assign(text.substr(0, nul));
    const char* const begin = f->m_text.data();
    const char* const end = begin + f->m_text.size();
    const char* p = begin;
    err_at = 0;

    // The tokens, then the program in postfix order.
    std::vector<val> toks;
    const auto fail_here = [&] {
        err_at = static_cast<size_t>(p - begin);
        return nullptr;
    };
    for (;;)
    {
        while (p < end && c_space(*p)) ++p;
        if (p >= end) break;
        // A '-' starts a number where an operand is due: first, or after any operator but ')'.
        const bool operand_due = toks.empty() || (toks.back().k == vk::op && toks.back().op != o_close);
        val t;
        if (c_digit(*p) || (operand_due && *p == '-' && p + 1 < end && c_digit(p[1])))
        {
            if (!parse_number(p, end, t)) return fail_here();
        }
        else if (*p == '"' || *p == '\'')
        {
            if (!parse_string(p, end, t)) return fail_here();
        }
        else if (*p == '.' && sel_char(p + 1, end))
        {
            ++p;
            const char* s = p;
            while (p < end && sel_char(p, end)) ++p;
            t.k = vk::sel;
            t.p = s;
            t.len = static_cast<size_t>(p - s);
        }
        else if (*p == '[')
        {
            ++p;
            std::vector<val> items;
            for (;;)
            {
                while (p < end && c_space(*p)) ++p;
                if (p < end && *p == ']')
                {
                    ++p;
                    break;
                }
                val e;
                if (p < end && (c_digit(*p) || *p == '-'))
                {
                    if (!parse_number(p, end, e)) return fail_here();
                }
                else if (p < end && (*p == '"' || *p == '\''))
                {
                    if (!parse_string(p, end, e)) return fail_here();
                }
                else
                    return fail_here();
                items.push_back(e);
                while (p < end && c_space(*p)) ++p;
                if (p < end && *p == ']')
                {
                    ++p;
                    break;
                }
                if (p >= end || *p != ',') return fail_here();
                ++p;
            }
            f->m_tuples.push_back(std::move(items));
            t.k = vk::tuple;
            t.items = f->m_tuples.back().data();
            t.len = f->m_tuples.back().size();
        }
        else if (c_alpha(*p) || op_char(*p))
        {
            const char* s = p;
            while (p < end && (c_alpha(*p) || op_char(*p))) ++p;
            const std::string_view run(s, static_cast<size_t>(p - s));
            if (run == "null")
                t.k = vk::null;
            else
            {
                size_t best = 0;
                for (const op_word& w : op_words)
                    if (w.word.size() > best && run.substr(0, w.word.size()) == w.word)
                    {
                        best = w.word.size();
                        t.op = w.code;
                    }
                // A run naming no operator is refused where the run ends.
                if (best == 0) return fail_here();
                p = s + best;
                t.k = vk::op;
            }
        }
        else
            return fail_here();
        toks.push_back(t);
    }

    // Shunting-yard, counting the values the program would leave so a missing operand is refused here; the reference
    // quotes these refusals from the start of the expression.
    std::vector<uint8_t> ops;
    int items = 0;
    const auto emit = [&](uint8_t op) {
        if (items < arity(op)) return false;
        val v;
        v.k = vk::op;
        v.op = op;
        f->m_prog.push_back(v);
        items = items - arity(op) + 1;
        return true;
    };
    for (const val& t : toks)
    {
        if (t.k != vk::op)
        {
            f->m_prog.push_back(t);
            ++items;
            continue;
        }
        if (t.op == o_open)
        {
            ops.push_back(o_open);
            continue;
        }
        if (t.op == o_close)
        {
            for (;;)
            {
                if (ops.empty()) return nullptr;
                const uint8_t top = ops.back();
                ops.pop_back();
                if (top == o_open) break;
                if (!emit(top)) return nullptr;
            }
            continue;
        }
        const int cur = precedence(t.op);
        while (!ops.empty() && ops.back() != o_open)
        {
            const int top = precedence(ops.back());
            if (top < cur) break;
            if (t.op == o_pow && top <= cur) break;
            const uint8_t o = ops.back();
            ops.pop_back();
            if (!emit(o)) return nullptr;
        }
        ops.push_back(t.op);
    }
    while (!ops.empty())
    {
        const uint8_t o = ops.back();
        ops.pop_back();
        if (o == o_open || !emit(o)) return nullptr;
    }
    if (items != 1) return nullptr;
    return f;
}

namespace
{

using val = vset_filter::val;
using vk = vset_filter::vk;

double to_num(const val& v)
{
    if (v.k == vk::num) return v.n;
    if (v.k == vk::str && v.len < 256)
    {
        double d = 0;
        return whole_double(v.p, v.len, d) ? d : 0;
    }
    return 0;
}

bool to_bool(const val& v)
{
    if (v.k == vk::num) return v.n != 0;
    if (v.k == vk::str) return v.len != 0;
    return v.k != vk::null;
}

bool same(const val& a, const val& b)
{
    if (a.k == vk::str && b.k == vk::str) return a.len == b.len && (a.len == 0 || std::memcmp(a.p, b.p, a.len) == 0);
    if (a.k == vk::num && b.k == vk::num) return a.n == b.n;
    if (a.k == vk::null || b.k == vk::null) return a.k == b.k;
    return to_num(a) == to_num(b);
}

bool json_space(char c) { return c_space(c); }
void skip_ws(const char*& p, const char* end)
{
    while (p < end && json_space(*p)) ++p;
}
bool json_num_char(char c) { return c_digit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E'; }

bool skip_jstring(const char*& p, const char* end)
{
    if (p >= end || *p != '"') return false;
    ++p;
    while (p < end)
    {
        if (*p == '\\')
        {
            if (p + 1 >= end) return false;
            p += 2;
            continue;
        }
        if (*p == '"')
        {
            ++p;
            return true;
        }
        ++p;
    }
    return false;
}

// An array or object passed over by counting its brackets of one kind, strings skipped whole.
bool skip_bracketed(const char*& p, const char* end, char open, char close)
{
    int depth = 1;
    ++p;
    while (p < end && depth > 0)
    {
        if (*p == '"')
        {
            if (!skip_jstring(p, end)) return false;
            continue;
        }
        if (*p == open) ++depth;
        else if (*p == close) --depth;
        ++p;
    }
    return depth == 0;
}

bool skip_word(const char*& p, const char* end, std::string_view w)
{
    if (static_cast<size_t>(end - p) < w.size() || std::memcmp(p, w.data(), w.size()) != 0) return false;
    p += w.size();
    return true;
}

bool skip_jvalue(const char*& p, const char* end)
{
    skip_ws(p, end);
    if (p >= end) return false;
    switch (*p)
    {
        case '"': return skip_jstring(p, end);
        case '{': return skip_bracketed(p, end, '{', '}');
        case '[': return skip_bracketed(p, end, '[', ']');
        case 't': return skip_word(p, end, "true");
        case 'f': return skip_word(p, end, "false");
        case 'n': return skip_word(p, end, "null");
        default:
        {
            const char* s = p;
            while (p < end && json_num_char(*p)) ++p;
            return p > s;
        }
    }
}

}   // namespace

// A JSON value as the language holds it: a number, a string (its escapes \n \r \t \\ \" read, others kept as the
// escaped byte), true and false as 1 and 0, null, and an array of these; an object or anything unreadable is none.
bool vset_filter::json_value(const char*& p, const char* end, unsigned depth, val& out) const
{
    if (depth >= 1000) return false;
    skip_ws(p, end);
    if (p >= end) return false;
    out = {};
    switch (*p)
    {
        case '"':
        {
            const char* start = ++p;
            const char* q = p;
            bool esc = false, escaped = false;
            size_t len = 0;
            while (q < end)
            {
                if (esc)
                {
                    esc = false;
                    ++q;
                    ++len;
                    escaped = true;
                    continue;
                }
                if (*q == '\\')
                {
                    esc = true;
                    ++q;
                    continue;
                }
                if (*q == '"') break;
                ++q;
                ++len;
            }
            if (q >= end) return false;
            out.k = vk::str;
            if (!escaped)
            {
                out.p = start;
                out.len = len;
            }
            else
            {
                std::string& s = m_own.emplace_back();
                s.reserve(len);
                for (const char* r = start; r < q; ++r)
                {
                    if (*r != '\\')
                    {
                        s.push_back(*r);
                        continue;
                    }
                    ++r;
                    switch (*r)
                    {
                        case 'n': s.push_back('\n'); break;
                        case 'r': s.push_back('\r'); break;
                        case 't': s.push_back('\t'); break;
                        default: s.push_back(*r); break;
                    }
                }
                out.p = s.data();
                out.len = s.size();
            }
            p = q + 1;
            return true;
        }
        case '[':
        {
            ++p;
            skip_ws(p, end);
            std::vector<val>& arr = m_arrays.emplace_back();
            if (p < end && *p == ']')
            {
                ++p;
                out.k = vk::tuple;
                return true;
            }
            for (;;)
            {
                val e;
                if (!json_value(p, end, depth + 1, e)) return false;
                arr.push_back(e);
                skip_ws(p, end);
                if (p >= end) return false;
                if (*p == ',')
                {
                    ++p;
                    skip_ws(p, end);
                    continue;
                }
                if (*p != ']') return false;
                ++p;
                out.k = vk::tuple;
                out.items = arr.data();
                out.len = arr.size();
                return true;
            }
        }
        case '{': return false;
        case 't':
        case 'f':
        case 'n':
        {
            const std::string_view w = *p == 't' ? "true" : *p == 'f' ? "false" : "null";
            if (static_cast<size_t>(end - p) < w.size() || std::memcmp(p, w.data(), w.size()) != 0) return false;
            const char* after = p + w.size();
            if (after < end && !json_space(*after) && *after != ',' && *after != ']' && *after != '}') return false;
            p = after;
            if (w == "null") out.k = vk::null;
            else
            {
                out.k = vk::num;
                out.n = w == "true" ? 1 : 0;
            }
            return true;
        }
        default:
        {
            if (!c_digit(*p) && *p != '-' && *p != '+') return false;
            char buf[256];
            size_t n = 0;
            const char* s = p;
            while (p < end && n < sizeof buf - 1 && json_num_char(*p)) buf[n++] = *p++;
            out.k = vk::num;
            if (!whole_double(buf, n, out.n))
            {
                p = s;
                return false;
            }
            return true;
        }
    }
}

// The value of a top-level field of the object `json`, false when there is none or the object cannot be read so far.
bool vset_filter::field(std::string_view json, std::string_view name, val& out) const
{
    const char* p = json.data();
    const char* const end = p + json.size();
    skip_ws(p, end);
    if (p >= end || *p != '{') return false;
    ++p;
    for (;;)
    {
        skip_ws(p, end);
        if (p >= end || *p != '"') return false;
        const char* key = p + 1;
        if (!skip_jstring(p, end)) return false;
        const size_t klen = static_cast<size_t>(p - 1 - key);
        // The key's bytes as written, escapes and all.
        const bool match = klen == name.size() && std::memcmp(key, name.data(), klen) == 0;
        skip_ws(p, end);
        if (p >= end || *p != ':') return false;
        ++p;
        skip_ws(p, end);
        if (p >= end) return false;
        if (match) return json_value(p, end, 0, out);
        if (!skip_jvalue(p, end)) return false;
        skip_ws(p, end);
        if (p >= end || *p != ',') return false;
        ++p;
    }
}

bool vset_filter::test(std::string_view json) const
{
    m_stack.clear();
    m_own.clear();
    m_arrays.clear();
    for (const val& t : m_prog)
    {
        if (t.k == vk::sel)
        {
            val v;
            if (t.len == 0 || !field(json, std::string_view(t.p, t.len), v)) return false;
            m_stack.push_back(v);
            continue;
        }
        if (t.k != vk::op)
        {
            m_stack.push_back(t);
            continue;
        }
        const val b = m_stack.back();
        m_stack.pop_back();
        val a;
        if (arity(t.op) == 2)
        {
            a = m_stack.back();
            m_stack.pop_back();
        }
        double r = 0;
        switch (t.op)
        {
            case o_not: r = to_bool(b) ? 0 : 1; break;
            case o_pow: r = std::pow(to_num(a), to_num(b)); break;
            case o_mul: r = to_num(a) * to_num(b); break;
            case o_div: r = to_num(a) / to_num(b); break;
            case o_mod: r = std::fmod(to_num(a), to_num(b)); break;
            case o_add: r = to_num(a) + to_num(b); break;
            case o_sub: r = to_num(a) - to_num(b); break;
            case o_gt: r = to_num(a) > to_num(b); break;
            case o_ge: r = to_num(a) >= to_num(b); break;
            case o_lt: r = to_num(a) < to_num(b); break;
            case o_le: r = to_num(a) <= to_num(b); break;
            case o_eq: r = same(a, b); break;
            case o_ne: r = !same(a, b); break;
            case o_in:
                if (b.k == vk::tuple)
                {
                    for (size_t i = 0; i < b.len; ++i)
                        if (same(a, b.items[i]))
                        {
                            r = 1;
                            break;
                        }
                }
                else if (a.k == vk::str && b.k == vk::str)
                    r = a.len <= b.len && std::string_view(b.p, b.len).find(std::string_view(a.p, a.len)) !=
                                              std::string_view::npos;
                break;
            case o_and: r = to_bool(a) && to_bool(b); break;
            case o_or: r = to_bool(a) || to_bool(b); break;
            default: break;
        }
        val v;
        v.k = vk::num;
        v.n = r;
        m_stack.push_back(v);
    }
    return !m_stack.empty() && to_bool(m_stack.back());
}

}   // namespace socketley::search
