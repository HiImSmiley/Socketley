#include "my_dialect.h"

#include <algorithm>
#include <map>
#include <unordered_set>
#include <cstring>

#include "sql_keywords.h"
#include "sql_token.h"

namespace socketley::sql::my
{

namespace
{

using lex::tk;

struct T
{
    tk k;
    uint32_t off, len;
    std::string low;   // a word in lower case
};

std::string lower(std::string_view s)
{
    std::string r(s);
    for (char& c : r)
        c = lex::lower(c);
    return r;
}

// A name as Postgres reads it as written: in double quotes, its own doubled.
std::string quote_name(std::string_view n)
{
    std::string r = "\"";
    for (const char c : n)
    {
        if (c == '"')
            r += '"';
        r += c;
    }
    r += '"';
    return r;
}

// A value as a standard-conforming literal.
std::string quote_text(std::string_view v)
{
    std::string r = "'";
    for (const char c : v)
    {
        if (c == '\'')
            r += '\'';
        r += c;
    }
    r += '\'';
    return r;
}

// The units INTERVAL takes, as Postgres spells one of each.
const char* interval_unit(std::string_view u)
{
    if (u == "microsecond") return "1 microsecond";
    if (u == "second") return "1 second";
    if (u == "minute") return "1 minute";
    if (u == "hour") return "1 hour";
    if (u == "day") return "1 day";
    if (u == "week") return "7 days";
    if (u == "month") return "1 month";
    if (u == "quarter") return "3 months";
    if (u == "year") return "1 year";
    return nullptr;
}

// INTERVAL's units of several fields ('1-2' YEAR_MONTH, '1 2:30' DAY_MINUTE), which socketley_my_interval reads.
bool compound_unit(std::string_view u)
{
    for (const std::string_view c : {"year_month", "day_hour", "day_minute", "day_second", "day_microsecond",
                                     "hour_minute", "hour_second", "hour_microsecond", "minute_second",
                                     "minute_microsecond", "second_microsecond"})
        if (u == c)
            return true;
    return false;
}

class translator
{
public:
    translator(std::string_view text, const dialect_context& cx, std::vector<translated>& out, pg::sql_error& err)
        : m_t(text), m_cx(cx), m_out(out), m_err(err)
    {
    }

    bool run(size_t from)
    {
        lex::lexer lx(m_t, dialect::mysql, from);
        lex::tok x{};
        while (lx.next(x))
        {
            T t{x.k, x.off, x.len, {}};
            if (x.k == tk::word)
                t.low = lower(m_t.substr(x.off, x.len));
            m_k.push_back(std::move(t));
        }
        size_t i = 0;
        while (i < m_k.size())
        {
            while (i < m_k.size() && m_k[i].k == tk::semicolon)
                ++i;
            if (i == m_k.size())
                break;
            size_t end = i;
            int depth = 0;
            while (end < m_k.size() && !(m_k[end].k == tk::semicolon && depth == 0))
            {
                depth += m_k[end].k == tk::lparen ? 1 : m_k[end].k == tk::rparen ? -1 : 0;
                ++end;
            }
            m_p = i;
            m_end = end;
            const size_t before = m_out.size();
            const uint32_t at = m_k[i].off;
            const uint32_t to = end < m_k.size() ? m_k[end].off + 1 : static_cast<uint32_t>(m_t.size());
            if (!statement())
            {
                // The statements before run, as MySQL runs a packet's statements up to the one in error.
                m_out.resize(before);
                return false;
            }
            for (size_t k = before; k < m_out.size(); ++k)
            {
                m_out[k].from = at;
                m_out[k].to = to;
            }
            i = end;
        }
        return true;
    }

private:
    // ── tokens ───────────────────────────────────────────────────────────────

    bool word(size_t i, std::string_view w) const
    {
        return i < m_end && m_k[i].k == tk::word && m_k[i].low == w;
    }
    bool at(std::string_view w) const { return word(m_p, w); }
    bool accept(std::string_view w)
    {
        if (!at(w))
            return false;
        ++m_p;
        return true;
    }
    bool kind(size_t i, tk k) const { return i < m_end && m_k[i].k == k; }
    std::string_view text(size_t i) const { return m_t.substr(m_k[i].off, m_k[i].len); }
    bool op(size_t i, std::string_view o) const { return kind(i, tk::op) && text(i) == o; }

    uint32_t chars_to(size_t byte) const
    {
        uint32_t n = 0;
        for (size_t b = 0; b < byte && b < m_t.size(); ++b)
            n += (static_cast<unsigned char>(m_t[b]) & 0xc0) != 0x80;
        return n + 1;
    }

    bool fail(size_t i, std::string state, std::string msg)
    {
        m_err = pg::sql_error{};
        m_err.sqlstate = std::move(state);
        m_err.message = std::move(msg);
        m_err.position = chars_to(i < m_k.size() ? m_k[i].off : m_t.size());
        return false;
    }
    // What names one row of `schema`.`table` in a sub-select (qualified by `qual`): its primary key, else its ctid.
    std::string row_id(std::string_view schema, std::string_view table, std::string_view qual) const
    {
        std::vector<std::string> key;
        if (m_cx.primary_key)
            m_cx.primary_key(schema.empty() ? m_cx.schema : schema, table, key);
        const std::string q = qual.empty() ? std::string() : std::string(qual) + ".";
        if (key.empty())
            return q + "ctid";
        if (key.size() == 1)
            return q + quote_name(key[0]);
        std::string r = "(";
        for (size_t k = 0; k < key.size(); ++k)
            r += (k ? ", " : "") + q + quote_name(key[k]);
        return r + ")";
    }

    bool syntax(size_t i)
    {
        return fail(i, "42601",
                    i < m_end ? "syntax error at or near \"" + std::string(text(i)) + "\"" : "syntax error at end of input");
    }
    bool refuse(size_t i, std::string what) { return fail(i, "0A000", std::move(what) + " is not supported"); }

    // The index after the parenthesis that closes the one at `i`.
    size_t close_of(size_t i) const
    {
        int depth = 0;
        for (size_t j = i; j < m_end; ++j)
        {
            depth += m_k[j].k == tk::lparen ? 1 : m_k[j].k == tk::rparen ? -1 : 0;
            if (depth == 0)
                return j + 1;
        }
        return m_end;
    }

    // The top-level comma-separated pieces of [from, to).
    std::vector<std::pair<size_t, size_t>> split(size_t from, size_t to) const
    {
        std::vector<std::pair<size_t, size_t>> r;
        if (from >= to)
            return r;
        int depth = 0;
        size_t s = from;
        for (size_t j = from; j < to; ++j)
        {
            depth += m_k[j].k == tk::lparen ? 1 : m_k[j].k == tk::rparen ? -1 : 0;
            if (depth == 0 && m_k[j].k == tk::comma)
            {
                r.emplace_back(s, j);
                s = j + 1;
            }
        }
        r.emplace_back(s, to);
        return r;
    }

    // The first token at depth 0 in [from, to) that is word `w`, or `to`.
    size_t find_word(size_t from, size_t to, std::string_view w) const
    {
        int depth = 0;
        for (size_t j = from; j < to; ++j)
        {
            depth += m_k[j].k == tk::lparen ? 1 : m_k[j].k == tk::rparen ? -1 : 0;
            if (depth == 0 && m_k[j].k == tk::word && m_k[j].low == w)
                return j;
        }
        return to;
    }

    // ── output ───────────────────────────────────────────────────────────────

    translated& cur() { return m_out.back(); }

    void put(std::string_view s, size_t src)
    {
        std::string& o = cur().sql;
        if (!o.empty() && o.back() != ' ' && o.back() != '(' && o.back() != '.' && !s.empty() && s[0] != ')' &&
            s[0] != ',' && s[0] != '.' && s[0] != '(')
            o += ' ';
        if (src < m_k.size())
            cur().map.emplace_back(static_cast<uint32_t>(o.size()), m_k[src].off);
        o.append(s);
    }
    void put(std::string_view s) { put(s, SIZE_MAX); }

    // A name token (a word or a backquoted name) as Postgres reads it; false for neither.
    bool name_of(size_t i, std::string& out) const
    {
        if (kind(i, tk::ident))
        {
            const std::string_view q = text(i);
            out.clear();
            for (size_t j = 1; j + 1 < q.size(); ++j)
            {
                out += q[j];
                if (q[j] == '`' && j + 2 < q.size() && q[j + 1] == '`')
                    ++j;
            }
            return true;
        }
        if (kind(i, tk::string) && m_cx.ansi_quotes && text(i)[0] == '"')
        {
            std::string v;
            if (!string_value(i, v))
                return false;
            out = v;
            return true;
        }
        if (kind(i, tk::word))
        {
            out.assign(text(i));
            return true;
        }
        return false;
    }

    // A string token's value, MySQL's backslash escapes read; false for one that is not a plain string.
    bool string_value(size_t i, std::string& v) const
    {
        std::string_view q = text(i);
        if (!q.empty() && q[0] == '_')
        {
            const size_t a = q.find('\'');
            if (a == std::string_view::npos)
                return false;
            q.remove_prefix(a);
        }
        else if (!q.empty() && (q[0] == 'n' || q[0] == 'N'))
            q.remove_prefix(1);
        if (q.size() < 2 || (q[0] != '\'' && q[0] != '"') || q.back() != q[0])
            return false;
        const char quote = q[0];
        v.clear();
        for (size_t j = 1; j + 1 < q.size(); ++j)
        {
            const char c = q[j];
            if (c == quote && j + 2 < q.size() && q[j + 1] == quote)
            {
                v += c;
                ++j;
                continue;
            }
            if (c == '\\' && m_cx.backslash_escapes && j + 2 < q.size())
            {
                const char n = q[++j];
                switch (n)
                {
                case '0': v += '\0'; break;
                case 'b': v += '\b'; break;
                case 'n': v += '\n'; break;
                case 'r': v += '\r'; break;
                case 't': v += '\t'; break;
                case 'Z': v += '\x1a'; break;
                // LIKE's own escapes keep their backslash, as MySQL keeps them.
                case '%': v += "\\%"; break;
                case '_': v += "\\_"; break;
                default: v += n; break;
                }
                continue;
            }
            v += c;
        }
        return true;
    }

    // A literal for a string token and the ones adjacent to it; `i` moves past them.
    bool literal(size_t& i)
    {
        const std::string_view q = text(i);
        const char c0 = lex::lower(q[0]);
        if ((c0 == 'x' || c0 == 'b') && q.size() > 1 && q[1] == '\'')
        {
            const std::string_view body = q.substr(2, q.size() - 3);
            if (c0 == 'x')
                put("'\\x" + std::string(body) + "'::bytea", i);
            else
                put("B'" + std::string(body) + "'", i);
            ++i;
            return true;
        }
        std::string v;
        if (!string_value(i, v))
            return syntax(i);
        const size_t first = i++;
        // Adjacent literals are one, as MySQL reads 'a' 'b'.
        while (kind(i, tk::string) && !(m_cx.ansi_quotes && text(i)[0] == '"'))
        {
            std::string more;
            if (!string_value(i, more))
                break;
            v += more;
            ++i;
        }
        if (v.find('\0') != std::string::npos)
            return fail(first, "22021", "a string with a NUL byte is not supported");
        // MySQL's zero date is the lowest of all, as -infinity is.
        if (v == "0000-00-00 00:00:00" || v == "0000-00-00")
            v = "-infinity";
        put(quote_text(v), first);
        return true;
    }

    void value(const var_value& v, size_t src)
    {
        if (!v.known || v.null)
            put("NULL", src);
        else if (v.number)
            put(v.text, src);
        else
            put(quote_text(v.text), src);
    }

    // ── expressions ──────────────────────────────────────────────────────────

    // [from, to) as Postgres' text; m_values marks VALUES(c) as EXCLUDED's column (ON DUPLICATE KEY UPDATE).
    bool emit(size_t from, size_t to)
    {
        const size_t outer_from = std::exchange(m_from, from);
        const bool ok = emit_range(from, to);
        m_from = outer_from;
        return ok;
    }

    bool emit_range(size_t from, size_t to)
    {
        size_t i = from;
        while (i < to)
        {
            const T& t = m_k[i];
            switch (t.k)
            {
            case tk::word:
                if (m_values && !m_alias.empty() && kind(i + 1, tk::dot) && text(i) == m_alias)
                {
                    put("EXCLUDED", i);
                    ++i;
                    continue;
                }
                if (!word_(i, to))
                    return false;
                continue;
            case tk::ident:
            {
                std::string n;
                name_of(i, n);
                put(m_values && !m_alias.empty() && kind(i + 1, tk::dot) && n == m_alias ? "EXCLUDED" : quote_name(n), i);
                ++i;
                continue;
            }
            case tk::string:
                if (m_cx.ansi_quotes && text(i)[0] == '"')
                {
                    std::string n;
                    name_of(i, n);
                    put(quote_name(n), i);
                    ++i;
                    continue;
                }
                if (!literal(i))
                    return false;
                continue;
            case tk::number:
            {
                // A number with an exponent is a DOUBLE in MySQL, not a DECIMAL.
                const std::string_view t = text(i);
                const bool dbl = t.find_first_of("eE") != std::string_view::npos && !(t.size() > 1 && (t[1] == 'x' || t[1] == 'X' || t[1] == 'b' || t[1] == 'B'));
                put(dbl ? "float8 '" + std::string(t) + "'" : std::string(t), i);
                ++i;
                continue;
            }
            case tk::param:
                put("$" + std::to_string(++cur().params), i);
                ++i;
                continue;
            case tk::uservar:
            {
                if (op(i + 1, ":="))
                    return refuse(i + 1, "assigning a user variable inside a statement (:=)");
                value(m_cx.user_var ? m_cx.user_var(user_var_name(i)) : var_value{}, i);
                ++i;
                continue;
            }
            case tk::sysvar:
            {
                std::string_view n = text(i).substr(2);
                std::string scope;
                if (const size_t dot = n.find('.'); dot != std::string_view::npos)
                {
                    scope = lower(n.substr(0, dot));
                    n.remove_prefix(dot + 1);
                }
                if (scope == "local")
                    scope = "session";
                const var_value v = m_cx.sys_var ? m_cx.sys_var(scope, lower(n)) : var_value{};
                if (!v.known)
                    return fail(i, "42704", "unrecognized system variable \"" + std::string(n) + "\"");
                value(v, i);
                // A select item that is the variable alone is named as written, as MySQL names it.
                const bool lead = i > 0 && (word(i - 1, "select") || kind(i - 1, tk::comma));
                const bool tail = i + 1 >= to || kind(i + 1, tk::comma) || word(i + 1, "from") ||
                                  word(i + 1, "limit") || word(i + 1, "into");
                if (lead && tail && m_select_depth == m_depth)
                    put("AS " + quote_name(text(i)));
                ++i;
                continue;
            }
            case tk::op:
                if (!op_(i, to))
                    return false;
                continue;
            case tk::lparen:
                ++m_depth;
                put("(", i);
                ++i;
                continue;
            case tk::rparen:
                --m_depth;
                put(")", i);
                ++i;
                continue;
            default:
                put(text(i), i);
                ++i;
                continue;
            }
        }
        return true;
    }

    // A MySQL JSON path of members and cells ($.a."b c"[0]) as the text[] Postgres' #> takes; false for wildcards.
    static bool json_path(std::string_view p, std::string& out)
    {
        size_t i = 0;
        while (i < p.size() && p[i] == ' ')
            ++i;
        if (i >= p.size() || p[i++] != '$')
            return false;
        out = "{";
        bool first = true;
        const auto add = [&](std::string_view k) {
            out += first ? "\"" : ",\"";
            first = false;
            for (const char c : k)
            {
                if (c == '"' || c == '\\')
                    out += '\\';
                out += c;
            }
            out += '"';
        };
        while (i < p.size())
        {
            if (p[i] == ' ')
                ++i;
            else if (p[i] == '.')
            {
                ++i;
                if (i < p.size() && p[i] == '"')
                {
                    const size_t end = p.find('"', i + 1);
                    if (end == std::string_view::npos)
                        return false;
                    add(p.substr(i + 1, end - i - 1));
                    i = end + 1;
                    continue;
                }
                const size_t from = i;
                while (i < p.size() && p[i] != '.' && p[i] != '[' && p[i] != ' ')
                    ++i;
                const std::string_view k = p.substr(from, i - from);
                if (k.empty() || k.find('*') != std::string_view::npos)
                    return false;
                add(k);
            }
            else if (p[i] == '[')
            {
                const size_t end = p.find(']', i);
                if (end == std::string_view::npos)
                    return false;
                const std::string_view k = p.substr(i + 1, end - i - 1);
                if (k.empty() || k.find_first_not_of("0123456789") != std::string_view::npos)
                    return false;
                add(k);
                i = end + 1;
            }
            else
                return false;
        }
        out += '}';
        return true;
    }

    bool op_(size_t& i, size_t)
    {
        const std::string_view o = text(i);
        if (o == "&&")
            put("AND", i);
        else if (o == "||")
            put(m_cx.pipes_as_concat ? "||" : "OR", i);
        else if (o == "!")
            put("NOT", i);
        else if (o == "<=>")
            put("IS NOT DISTINCT FROM", i);
        else if (o == "^")
            put("#", i);
        else if (o == ":=")
            return refuse(i, "assignment with := inside a statement");
        else if (o == "->" || o == "->>")
        {
            // col->'$.a' as col #> '{a}', ->> its text; the path must be a constant, as MySQL's must.
            std::string path, pg;
            if (!kind(i + 1, tk::string) || !string_value(i + 1, path) || !json_path(path, pg))
                return refuse(i, "the JSON operators -> and ->> with this path");
            put(o == "->" ? "#> " : "#>> ", i);
            put(quote_text(pg));
            i += 2;
            return true;
        }
        else
            put(o, i);
        ++i;
        return true;
    }

    // A word: a keyword, a name, or a function's name before its parenthesis.
    bool word_(size_t& i, size_t to)
    {
        const std::string& w = m_k[i].low;
        if (kind(i + 1, tk::lparen) && i + 1 < to)
        {
            // A keyword that opens a parenthesis is not a call: IN (...), EXISTS (...), AS (...), ON (...).
            static constexpr std::string_view not_calls[] = {
                "in", "exists", "as", "on", "using", "and", "or", "not", "from", "join", "where", "select", "over",
                "filter", "within", "any", "all", "some", "into", "when", "then", "else", "by", "with", "set", "is",
                "table", "lateral", "union", "except", "intersect", "having", "like", "between", "returning",
                "default", "check", "key", "primary", "unique", "references", "index", "row", "array", "values",
                "xor", "div", "regexp", "rlike"};
            if (std::find(std::begin(not_calls), std::end(not_calls), w) == std::end(not_calls))
                return call(i, to);
        }
        if (w == "values" && m_values && kind(i + 1, tk::lparen))
        {
            // VALUES(c) in ON DUPLICATE KEY UPDATE: the row that would have been inserted.
            const size_t close = close_of(i + 1);
            std::string n;
            if (close != i + 4 || !name_of(i + 2, n))
                return syntax(i);
            put("EXCLUDED." + quote_name(n), i);
            i = close;
            return true;
        }
        if ((w == "date" || w == "time" || w == "timestamp") && kind(i + 1, tk::string))
        {
            // DATE 'x', TIME 'x' and TIMESTAMP 'x': typed literals, the type named as Postgres folds it.
            put(w, i);
            ++i;
            return true;
        }
        if (w == "true" || w == "false")
        {
            // TRUE is 1 in MySQL, but IS TRUE stays a test.
            if (i > 0 && (word(i - 1, "is") || (word(i - 1, "not") && word(i - 2, "is"))))
                put(w, i);
            else
                put(w == "true" ? "1" : "0", i);
            ++i;
            return true;
        }
        if (w == "div")
        {
            // a DIV b as a / socketley_my_div_int(b): the precedence of /, and a mark the binder reads as DIV.
            size_t end = i + 1;
            while (end < to && (op(end, "-") || op(end, "+") || op(end, "~")))
                ++end;
            end = operand_end(end, to);
            put("/ socketley_my_div_int(", i);
            if (!emit(i + 1, end))
                return false;
            put(")");
            i = end;
            return true;
        }
        if (w == "mod")
        {
            put("%", i);
            ++i;
            return true;
        }
        if (w == "xor")
            return xor_(i, to);
        if (w == "regexp" || w == "rlike" || (w == "not" && (word(i + 1, "regexp") || word(i + 1, "rlike"))))
        {
            // a REGEXP b as a ~ socketley_my_regexp(b, flags): the pattern with MySQL's case and newline rules.
            const bool neg = w == "not";
            size_t from = i + (neg ? 2 : 1);
            if (word(from, "binary"))
                ++from;
            const bool bin = from != i + (neg ? 2 : 1);
            const size_t end = operand_end(from, to);
            put(neg ? "!~ socketley_my_regexp(" : "~ socketley_my_regexp(", i);
            if (!emit(from, end))
                return false;
            put(std::string(", '") + (m_cx.ci && !bin ? "i" : "c") + "')");
            i = end;
            return true;
        }
        if (w == "binary" && i + 1 < to && !kind(i + 1, tk::rparen) && !kind(i + 1, tk::comma))
        {
            // BINARY x compares x by its bytes, as its text does.
            const size_t end = operand_end(i + 1, to);
            put("(", i);
            if (!emit(i + 1, end))
                return false;
            put(") COLLATE \"C\"");
            i = end;
            return true;
        }
        if (w == "interval")
            return interval(i, to);
        if (w == "current_timestamp" || w == "localtimestamp" || w == "localtime" || w == "current_time" ||
            w == "utc_timestamp")
        {
            put(w == "current_time" ? "LOCALTIME(0)" : "LOCALTIMESTAMP(0)", i);
            ++i;
            return true;
        }
        if (w == "sql_calc_found_rows")
        {
            cur().found_rows = true;
            ++i;
            return true;
        }
        if (w == "sql_no_cache" || w == "sql_cache" || w == "high_priority" || w == "sql_small_result" ||
            w == "sql_big_result" || w == "sql_buffer_result" || w == "low_priority" || w == "delayed" ||
            w == "quick")
        {
            ++i;
            return true;
        }
        if (w == "straight_join")
        {
            if (i > 0 && word(i - 1, "select"))
            {
                ++i;
                return true;
            }
            put("JOIN", i);
            ++i;
            return true;
        }
        if ((w == "use" || w == "force" || w == "ignore") && (word(i + 1, "index") || word(i + 1, "key")))
        {
            // An index hint: the planner chooses by itself.
            size_t j = i + 2;
            if (word(j, "for"))
            {
                ++j;
                if (word(j, "join"))
                    ++j;
                else if (word(j, "order") || word(j, "group"))
                    j += 2;
            }
            if (!kind(j, tk::lparen))
                return syntax(j);
            i = close_of(j);
            return true;
        }
        if (w == "lock" && word(i + 1, "in") && word(i + 2, "share") && word(i + 3, "mode"))
        {
            put("FOR SHARE", i);
            i += 4;
            return true;
        }
        if (w == "collate")
        {
            std::string n;
            if (!name_of(i + 1, n) && !kind(i + 1, tk::string))
                return syntax(i + 1);
            if (kind(i + 1, tk::string))
                string_value(i + 1, n);
            n = lower(n);
            // A binary collation compares bytes: the value's text does; the others are the column's own.
            if (n.ends_with("_bin") || n == "binary")
                put(" COLLATE \"C\"", i);
            i += 2;
            return true;
        }
        if (w == "from" && word(i + 1, "dual"))
        {
            i += 2;
            return true;
        }
        if (w == "limit")
            return limit(i, to);
        if (w == "select")
            m_select_depth = m_depth;
        // A keyword stays as written; any other word is a name, kept as MySQL spells it.
        if (ast::keyword_class(w) != ast::kw_class::none ||
            ((w == "delete" || w == "update") && i > 0 && word(i - 1, "on")))
            put(text(i), i);
        else
            put(quote_name(text(i)), i);
        ++i;
        return true;
    }

    // The end of the operand that starts at `i`: a name with its qualifiers, a literal, a call or a parenthesis.
    size_t operand_end(size_t i, size_t to) const
    {
        if (i >= to)
            return to;
        if (kind(i, tk::lparen))
            return close_of(i);
        if (kind(i, tk::word) && kind(i + 1, tk::lparen))
            return close_of(i + 1);
        size_t j = i + 1;
        while (j + 1 < to && kind(j, tk::dot))
            j += 2;
        return std::min(j, to);
    }

    // Whether token j ends an operand of XOR, which binds below AND and NOT and above OR.
    bool xor_bound(size_t j) const
    {
        static constexpr std::string_view words[] = {"or", "xor", "select", "where", "having", "on", "when", "then",
                                                     "else", "end", "set", "distinct", "from", "group", "order",
                                                     "limit", "as", "into", "union", "window", "for", "lock"};
        if (kind(j, tk::comma) || (op(j, "||") && !m_cx.pipes_as_concat))
            return true;
        return kind(j, tk::word) && std::find(std::begin(words), std::end(words), m_k[j].low) != std::end(words);
    }

    // a XOR b as (NOT NOT a) <> (NOT NOT b): NOT reads each as MySQL's truth, and NULL stays NULL.
    bool xor_(size_t& i, size_t to)
    {
        size_t l = i;
        for (int depth = 0; l > m_from; --l)
        {
            const size_t j = l - 1;
            if (kind(j, tk::rparen))
                ++depth;
            else if (kind(j, tk::lparen) && depth-- == 0)
                break;
            else if (depth == 0 && xor_bound(j) && !word(j, "xor"))
                break;
        }
        size_t r = i + 1;
        for (int depth = 0; r < to; ++r)
        {
            if (kind(r, tk::lparen))
                ++depth;
            else if (kind(r, tk::rparen) && depth-- == 0)
                break;
            else if (depth == 0 && xor_bound(r))
                break;
        }
        if (l == i || r == i + 1)
            return syntax(i);
        // The left operand is out already: its text from where its first token went.
        auto& map = cur().map;
        const uint32_t src = m_k[l].off;
        const auto at = std::find_if(map.begin(), map.end(), [src](const auto& m) { return m.second >= src; });
        if (at == map.end())
            return syntax(i);
        const uint32_t pos = at->first;
        static constexpr std::string_view open = "(NOT NOT (";
        cur().sql.insert(pos, open);
        for (auto& m : map)
            if (m.first >= pos)
                m.first += static_cast<uint32_t>(open.size());
        put(")) <> (NOT NOT (", i);
        if (!emit(i + 1, r))
            return false;
        put("))");
        i = r;
        return true;
    }

    // INTERVAL expr unit, as the expression's multiple of one unit.
    bool interval(size_t& i, size_t to)
    {
        size_t u = i + 1;
        int depth = 0;
        for (; u < to; ++u)
        {
            depth += m_k[u].k == tk::lparen ? 1 : m_k[u].k == tk::rparen ? -1 : 0;
            if (depth == 0 && m_k[u].k == tk::word && (interval_unit(m_k[u].low) || compound_unit(m_k[u].low)) &&
                u > i + 1)
                break;
        }
        if (u >= to)
            return refuse(i, "this INTERVAL");
        if (compound_unit(m_k[u].low))
        {
            put("socketley_my_interval(CAST((", i);
            if (!emit(i + 1, u))
                return false;
            put(") AS text), '" + m_k[u].low + "')");
            i = u + 1;
            return true;
        }
        put("(CAST((", i);
        if (!emit(i + 1, u))
            return false;
        put(") AS double precision) * interval '" + std::string(interval_unit(m_k[u].low)) + "')");
        i = u + 1;
        return true;
    }

    // LIMIT n | LIMIT n OFFSET m | LIMIT m, n.
    bool limit(size_t& i, size_t to)
    {
        size_t e = i + 1;
        while (e < to && !word(e, "for") && !word(e, "lock") && !word(e, "into") && !kind(e, tk::rparen) &&
               !word(e, "union"))
            ++e;
        const auto parts = split(i + 1, e);
        if (parts.size() == 2)
        {
            put("LIMIT", i);
            if (!emit(parts[1].first, parts[1].second))
                return false;
            put("OFFSET");
            if (!emit(parts[0].first, parts[0].second))
                return false;
            i = e;
            return true;
        }
        put("LIMIT", i);
        ++i;
        return true;
    }

    // Every argument of the call at `i` emitted into its own string.
    bool args_of(size_t i, std::vector<std::string>& out, std::vector<std::pair<size_t, size_t>>& parts)
    {
        const size_t close = close_of(i + 1);
        parts = split(i + 2, close - 1);
        out.clear();
        for (const auto& [a, b] : parts)
        {
            std::string saved;
            saved.swap(cur().sql);
            const size_t mark = cur().map.size();
            if (!emit(a, b))
                return false;
            std::string arg;
            arg.swap(cur().sql);
            cur().sql.swap(saved);
            cur().map.resize(mark);
            out.push_back(std::move(arg));
        }
        return true;
    }

    bool call(size_t& i, size_t to)
    {
        const std::string w = m_k[i].low;
        const size_t close = close_of(i + 1);
        if (close > to)
            return syntax(to);
        std::vector<std::string> a;
        std::vector<std::pair<size_t, size_t>> parts;
        const auto plain = [&](std::string_view name) {
            put(std::string(name) + "(", i);
            if (!emit(i + 2, close - 1))
                return false;
            put(")");
            i = close;
            return true;
        };
        const auto with_args = [&](size_t n_min, size_t n_max) {
            if (!args_of(i, a, parts))
                return false;
            if (a.size() == 1 && a[0].empty())
                a.clear();
            if (a.size() < n_min || a.size() > n_max)
                return fail(i, "42883", "function " + w + " does not take " + std::to_string(a.size()) + " arguments");
            return true;
        };
        const auto done = [&](std::string s) {
            put(s, i);
            i = close;
            return true;
        };
        if (w == "ifnull")
            return with_args(2, 2) && done("coalesce(" + a[0] + ", " + a[1] + ")");
        if (w == "if")
            return with_args(3, 3) && done("(CASE WHEN " + a[0] + " THEN " + a[1] + " ELSE " + a[2] + " END)");
        if (w == "isnull")
            return with_args(1, 1) && done("((" + a[0] + ") IS NULL)");
        if (w == "concat")
        {
            if (!with_args(1, 1000))
                return false;
            std::string s = "(";
            for (size_t k = 0; k < a.size(); ++k)
                s += (k ? " || (" : "(") + a[k] + ")::text";
            return done(s + ")");
        }
        if (w == "group_concat")
            return group_concat(i, close);
        if (w == "now" || w == "sysdate" || w == "current_timestamp" || w == "localtimestamp" || w == "localtime")
            return with_args(0, 1) && done("LOCALTIMESTAMP(" + (a.empty() ? std::string("0") : a[0]) + ")");
        if (w == "utc_timestamp")
            return with_args(0, 1) &&
                   done("(CURRENT_TIMESTAMP(" + (a.empty() ? std::string("0") : a[0]) + ") AT TIME ZONE 'UTC')");
        if (w == "utc_date")
            return with_args(0, 0) && done("(CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date");
        if (w == "utc_time")
            return with_args(0, 1) &&
                   done("(CURRENT_TIMESTAMP(" + (a.empty() ? std::string("0") : a[0]) + ") AT TIME ZONE 'UTC')::time");
        if (w == "timestampdiff" || w == "timestampadd")
        {
            // TIMESTAMPDIFF(unit, a, b): whole units from a to b; TIMESTAMPADD(unit, n, t).
            if (!with_args(3, 3))
                return false;
            std::string u = lower(std::string(text(parts[0].first)));
            if (u.starts_with("sql_tsi_"))
                u = u.substr(8);
            const char* unit = parts[0].second == parts[0].first + 1 ? interval_unit(u) : nullptr;
            if (!unit)
                return syntax(parts[0].first);
            if (w == "timestampadd")
            {
                // A date stays a date where the unit is a day or more, as DATE_ADD's does.
                std::string lit;
                if (kind(parts[2].first, tk::string) && parts[2].second == parts[2].first + 1 &&
                    string_value(parts[2].first, lit) && lit.size() == 10 &&
                    (u == "day" || u == "week" || u == "month" || u == "quarter" || u == "year"))
                    return done("((" + a[2] + ")::date + (" + a[1] + ") * interval '" + unit + "')::date");
                if (u == "day" || u == "week" || u == "month" || u == "quarter" || u == "year")
                    return done("socketley_my_date_add(" + a[2] + ", (" + a[1] + ") * interval '" + unit + "')");
                return done("(socketley_my_datetime(" + a[2] + ") + (" + a[1] + ") * interval '" + unit + "')");
            }
            const std::string x = "socketley_my_datetime(" + a[1] + ")", y = "socketley_my_datetime(" + a[2] + ")";
            if (u == "month" || u == "quarter" || u == "year")
                return done("div(socketley_my_months(" + x + ", " + y + "), " +
                            (u == "month" ? "1" : u == "quarter" ? "3" : "12") + ")::bigint");
            const char* per = u == "microsecond" ? "1" : u == "second" ? "1000000" : u == "minute" ? "60000000"
                            : u == "hour" ? "3600000000" : u == "day" ? "86400000000" : "604800000000";
            return done("div(extract(epoch from (" + y + " - " + x + ")) * 1000000, " + per + ")::bigint");
        }
        if (w == "sleep")
            return with_args(1, 1) && done("socketley_my_sleep(" + a[0] + ")");
        if (w == "strcmp")
            return with_args(2, 2) &&
                   done("(CASE WHEN (" + a[0] + ") < (" + a[1] + ") THEN -1 WHEN (" + a[0] + ") > (" + a[1] +
                        ") THEN 1 WHEN (" + a[0] + ") = (" + a[1] + ") THEN 0 END)");
        if (w == "curdate" || w == "current_date")
            return with_args(0, 0) && done("CURRENT_DATE");
        if (w == "curtime" || w == "current_time")
            return with_args(0, 1) && done("LOCALTIME(" + (a.empty() ? std::string("0") : a[0]) + ")");
        if (w == "unix_timestamp")
            return with_args(0, 1) &&
                   done(a.empty() ? "extract(epoch from CURRENT_TIMESTAMP(0))::bigint"
                                  : "extract(epoch from (" + a[0] + ")::timestamp AT TIME ZONE current_setting('TimeZone'))::bigint");
        if (w == "from_unixtime")
        {
            if (!with_args(1, 2))
                return false;
            const std::string t = "to_timestamp(" + a[0] + ")::timestamp(0)";
            return done(a.size() == 1 ? t : "socketley_my_date_format(" + t + ", " + a[1] + ")");
        }
        if (w == "date_format")
            return with_args(2, 2) && done("socketley_my_date_format(" + a[0] + ", " + a[1] + ")");
        if (w == "str_to_date")
        {
            // A DATE, a TIME or a DATETIME by what the format reads, as MySQL types its answer.
            if (!with_args(2, 2))
                return false;
            std::string f;
            if (!kind(parts[1].first, tk::string) || parts[1].second != parts[1].first + 1 || !string_value(parts[1].first, f))
                return done("socketley_my_str_to_date(" + a[0] + ", " + a[1] + ")");
            bool day = false, clock = false, frac = false;
            for (size_t k = 0; k + 1 < f.size(); ++k)
                if (f[k] == '%')
                {
                    const char c = f[++k];
                    day = day || std::string_view("YymcdeMbjDaWUuVvXxw").find(c) != std::string_view::npos;
                    clock = clock || std::string_view("HkhIliSsfpTr").find(c) != std::string_view::npos;
                    frac = frac || c == 'f';
                }
            const std::string x = "socketley_my_str_to_date(" + a[0] + ", " + a[1] + ")";
            return done(day && !clock ? "(" + x + ")::date"
                        : clock && !day ? "(" + x + ")::time(" + (frac ? "6" : "0") + ")"
                                        : "(" + x + ")::timestamp(" + (frac ? "6" : "0") + ")");
        }
        if (w == "get_format")
        {
            // GET_FORMAT(DATE|TIME|DATETIME|TIMESTAMP, 'EUR'|'USA'|'JIS'|'ISO'|'INTERNAL'): the format's text.
            if (!with_args(2, 2))
                return false;
            std::string t = lower(std::string(text(parts[0].first))), f;
            if (!kind(parts[1].first, tk::string) || !string_value(parts[1].first, f))
                return done("NULL");
            f = lower(f);
            static const std::map<std::string, const char*> formats = {
                {"date usa", "%m.%d.%Y"}, {"date jis", "%Y-%m-%d"}, {"date iso", "%Y-%m-%d"}, {"date eur", "%d.%m.%Y"},
                {"date internal", "%Y%m%d"}, {"datetime usa", "%Y-%m-%d %H.%i.%s"}, {"datetime jis", "%Y-%m-%d %H:%i:%s"},
                {"datetime iso", "%Y-%m-%d %H:%i:%s"}, {"datetime eur", "%Y-%m-%d %H.%i.%s"},
                {"datetime internal", "%Y%m%d%H%i%s"}, {"time usa", "%h:%i:%s %p"}, {"time jis", "%H:%i:%s"},
                {"time iso", "%H:%i:%s"}, {"time eur", "%H.%i.%s"}, {"time internal", "%H%i%s"}};
            if (t == "timestamp")
                t = "datetime";
            const auto it = formats.find(t + " " + f);
            return done(it == formats.end() ? std::string("NULL") : quote_text(it->second));
        }
        if (w == "date_add" || w == "adddate" || w == "date_sub" || w == "subdate")
        {
            if (!with_args(2, 2))
                return false;
            const bool sub = w == "date_sub" || w == "subdate";
            // ADDDATE(d, n) counts days.
            const bool iv = word(parts[1].first, "interval");
            const std::string by = iv ? a[1] : "(" + a[1] + ") * interval '1 day'";
            // A date stays a date where the interval counts whole days or more, as MySQL's DATE_ADD returns DATE then.
            const size_t unit = parts[1].second - 1;
            const bool days = !iv || word(unit, "day") || word(unit, "week") || word(unit, "month") ||
                              word(unit, "quarter") || word(unit, "year") || word(unit, "year_month");
            std::string lit;
            const bool date_lit = kind(parts[0].first, tk::string) && parts[0].second == parts[0].first + 1 &&
                                  string_value(parts[0].first, lit) && lit.size() == 10;
            if (date_lit && days)
                return done("((" + a[0] + ")::date " + (sub ? "- " : "+ ") + by + ")::date");
            if (days)
                return done("socketley_my_date_add(" + a[0] + ", " + (sub ? "-(" + by + ")" : by) + ")");
            return done("((" + a[0] + ")::timestamp " + (sub ? "- " : "+ ") + by + ")");
        }
        if (w == "datediff")
            return with_args(2, 2) && done("((" + a[0] + ")::date - (" + a[1] + ")::date)");
        // A part of a date by MySQL's rules: a text literal read leniently, anything else as a DATETIME.
        const auto date_part = [&](std::string unit, size_t arg, const std::string& x) {
            const bool lit = kind(arg, tk::string) && parts.size() && parts.back().second == arg + 1;
            return done("socketley_my_extract(" + quote_text(unit) + ", " +
                        (lit ? x : "socketley_my_datetime(" + x + ")") + ")");
        };
        if (w == "year" || w == "month" || w == "day" || w == "dayofmonth" || w == "hour" || w == "minute" ||
            w == "second" || w == "quarter" || w == "dayofyear" || w == "microsecond" || w == "dayofweek" ||
            w == "weekday" || w == "weekofyear")
        {
            if (!with_args(1, 1))
                return false;
            return date_part(w == "dayofmonth" ? "day" : w, parts[0].first, a[0]);
        }
        if (w == "extract")
        {
            // EXTRACT(unit FROM x), the units of several fields too (YEAR_MONTH .. SECOND_MICROSECOND).
            if (close < i + 6 || !kind(i + 2, tk::word) || !word(i + 3, "from"))
                return syntax(i + 2);
            const std::string saved = cur().sql;
            const size_t mark = cur().map.size();
            if (!emit(i + 4, close - 1))
                return false;
            std::string x = cur().sql.substr(saved.size());
            cur().sql.resize(saved.size());
            cur().map.resize(mark);
            parts.assign(1, {i + 4, close - 1});
            return date_part(m_k[i + 2].low, i + 4, x);
        }
        if (w == "date")
            return with_args(1, 1) && done("(" + a[0] + ")::date");
        if (w == "timestamp")
            return with_args(1, 1) && done("(" + a[0] + ")::timestamp(0)");
        // What the statements before this one left, read when it runs: they may run in the same packet before it.
        if (w == "last_insert_id" || w == "found_rows" || w == "row_count")
        {
            cur().late = true;
            return with_args(0, 0) && done("current_setting('socketley_my." + w + "')::bigint");
        }
        if (w == "database" || w == "schema")
            return with_args(0, 0) && done(m_cx.schema.empty() ? std::string("NULL") : quote_text(m_cx.schema));
        if (w == "user" || w == "current_user" || w == "session_user" || w == "system_user")
            return with_args(0, 0) && done(quote_text(std::string(m_cx.user) + "@%"));
        if (w == "connection_id")
            return with_args(0, 0) && done(std::to_string(m_cx.connection_id));
        if (w == "version")
            return with_args(0, 0) && done(quote_text(server_version_text));
        if (w == "length")
            return plain("octet_length");
        if (w == "lcase")
            return plain("lower");
        if (w == "ucase")
            return plain("upper");
        if (w == "locate" || w == "position")
        {
            if (!with_args(2, 3))
                return false;
            if (a.size() == 2)
                return done("strpos(" + a[1] + ", " + a[0] + ")");
            return done("(CASE WHEN strpos(substr(" + a[1] + ", " + a[2] + "), " + a[0] + ") = 0 THEN 0 ELSE strpos(substr(" +
                        a[1] + ", " + a[2] + "), " + a[0] + ") + (" + a[2] + ") - 1 END)");
        }
        if (w == "instr")
            return with_args(2, 2) && done("strpos(" + a[0] + ", " + a[1] + ")");
        if (w == "rand")
            return with_args(0, 1) && done("random()");
        if (w == "weight_string")
        {
            // WEIGHT_STRING(x AS CHAR(n)) and AS BINARY(n): the expression before AS, the length and kind after it.
            size_t as = 0;
            for (size_t j = i + 2; j + 1 < close && !as; ++j)
                if (m_k[j].k == tk::lparen)
                    j = close_of(j) - 1;
                else if (m_k[j].low == "as")
                    as = j;
            // A hexadecimal literal alone is the binary string it is outside a number's context.
            if (!as && close == i + 4 && m_k[i + 2].k == tk::number && text(i + 2).size() > 2 &&
                lex::lower(text(i + 2)[1]) == 'x')
                return done("socketley_my_weight_string('\\x" + std::string(text(i + 2).size() % 2 ? "0" : "") +
                            std::string(text(i + 2).substr(2)) + "'::bytea)");
            if (!as)
                return with_args(1, 1) && done("socketley_my_weight_string(" + a[0] + ")");
            const bool bin = m_k[as + 1].low == "binary";
            if (!bin && m_k[as + 1].low != "char")
                return syntax(as + 1);
            std::string n = "65535";
            if (as + 4 < close - 1 && m_k[as + 2].k == tk::lparen && m_k[as + 4].k == tk::rparen)
                n = std::string(text(as + 3));
            if (n.empty() || !std::all_of(n.begin(), n.end(), [](char c) { return c >= '0' && c <= '9'; }))
                return syntax(as + 3);
            std::string saved;
            saved.swap(cur().sql);
            const size_t mark = cur().map.size();
            if (!emit(i + 2, as))
                return false;
            std::string x;
            x.swap(cur().sql);
            cur().sql.swap(saved);
            cur().map.resize(mark);
            return done("socketley_my_weight_string(" + x + ", " + n + ", " + (bin ? "1" : "0") + ")");
        }
        if (w == "truncate")
            return with_args(2, 2) && done("socketley_my_truncate(" + a[0] + ", " + a[1] + ")");
        if (w == "round")
            return with_args(1, 2) &&
                   done(a.size() == 1 ? "round(" + a[0] + ")" : "socketley_my_round(" + a[0] + ", " + a[1] + ")");
        if (w == "pow")
            return plain("power");
        if (w == "log")
        {
            if (!with_args(1, 2))
                return false;
            return done(a.size() == 1 ? "socketley_my_ln(" + a[0] + ")" : "socketley_my_log(" + a[0] + ", " + a[1] + ")");
        }
        if (w == "sha1" || w == "sha")
            return with_args(1, 1) && done("encode(digest((" + a[0] + ")::text, 'sha1'), 'hex')");
        if (w == "sha2")
        {
            if (!with_args(2, 2))
                return false;
            const std::string bits = a[1] == "0" ? "256" : a[1];
            if (bits != "224" && bits != "256" && bits != "384" && bits != "512")
                return done("NULL");
            return done("encode(digest((" + a[0] + ")::text, 'sha" + bits + "'), 'hex')");
        }
        if (w == "uuid")
            return with_args(0, 0) && done("gen_random_uuid()::text");
        if (w == "find_in_set")
            return with_args(2, 2) &&
                   done("coalesce(array_position(string_to_array((" + a[1] + ")::text, ','), (" + a[0] + ")::text), 0)");
        if (w == "field")
        {
            if (!with_args(2, 1000))
                return false;
            std::string s = "(CASE (" + a[0] + ")";
            for (size_t k = 1; k < a.size(); ++k)
                s += " WHEN " + a[k] + " THEN " + std::to_string(k);
            return done(s + " ELSE 0 END)");
        }
        if (w == "space")
            return with_args(1, 1) && done("repeat(' ', " + a[0] + ")");
        if (w == "any_value")
            return with_args(1, 1) && done("(" + a[0] + ")");
        if (w == "std" || w == "stddev")
            return plain("stddev_pop");
        if (w == "variance")
            return plain("var_pop");
        if (w == "regexp_like")
        {
            if (!with_args(2, 3))
                return false;
            const std::string mt = (m_cx.ci ? "'i' || " : "'c' || ") + (a.size() == 3 ? "coalesce(" + a[2] + ", '')" : std::string("''"));
            return done("((" + a[0] + ") ~ socketley_my_regexp(" + a[1] + ", " + mt + "))");
        }
        if (w == "json_extract")
            return with_args(2, 2) && done("jsonb_path_query_first((" + a[0] + ")::jsonb, (" + a[1] + ")::jsonpath)");
        if (w == "json_unquote")
            return with_args(1, 1) && done("((" + a[0] + ")::jsonb #>> '{}')");
        if (w == "json_object")
            return plain("jsonb_build_object");
        if (w == "json_array")
            return plain("jsonb_build_array");
        if (w == "cast" || w == "convert")
            return cast(i, close);
        if (w == "match")
            return refuse(i, "MATCH ... AGAINST (FULLTEXT search)");
        if (w == "substring_index")
        {
            if (!with_args(3, 3))
                return false;
            return done("(CASE WHEN (" + a[2] + ") >= 0 THEN array_to_string((string_to_array(" + a[0] + ", " + a[1] +
                        "))[1:(" + a[2] + ")], " + a[1] + ") ELSE array_to_string((string_to_array(" + a[0] + ", " + a[1] +
                        "))[cardinality(string_to_array(" + a[0] + ", " + a[1] + ")) + (" + a[2] + ") + 1:], " + a[1] + ") END)");
        }
        if (w == "substring" || w == "substr" || w == "mid")
        {
            // SUBSTRING(s, pos [, len]) as MySQL's: a negative pos counts from the end, 0 gives nothing.
            if (const size_t from = find_word(i + 2, close - 1, "from"); from < close - 1)
            {
                // SUBSTRING(s FROM pos [FOR len]).
                const size_t for_at = find_word(from + 1, close - 1, "for");
                put("socketley_my_substr(", i);
                if (!emit(i + 2, from))
                    return false;
                put(",");
                if (!emit(from + 1, for_at))
                    return false;
                if (for_at < close - 1)
                {
                    put(",");
                    if (!emit(for_at + 1, close - 1))
                        return false;
                }
                put(")");
                i = close;
                return true;
            }
            return with_args(2, 3) && done("socketley_my_substr(" + a[0] + ", " + a[1] + (a.size() == 3 ? ", " + a[2] : "") + ")");
        }
        if (w == "char")
        {
            // CHAR(n, ... [USING charset]): every string is UTF-8 here.
            const size_t using_at = find_word(i + 2, close - 1, "using");
            put("socketley_my_char(", i);
            if (!emit(i + 2, std::min(using_at, close - 1)))
                return false;
            put(")");
            i = close;
            return true;
        }
        if (w == "collation" && close == i + 4 && kind(i + 2, tk::string))
            return done(m_cx.ci ? "'utf8mb4_0900_ai_ci'" : "'utf8mb4_bin'");
        if (w == "collation")
            return with_args(1, 1) &&
                   done("socketley_my_collation(" + a[0] + ", " + (m_cx.ci ? "'utf8mb4_0900_ai_ci'" : "'utf8mb4_bin'") + ")");
        if (w == "coercibility")
        {
            // MySQL's derivations: a column 2, a session's name 3, a constant string 4, a number 5, NULL 6, COLLATE 0.
            if (!with_args(1, 1))
                return false;
            const auto [f, t] = parts[0];
            int c = 4;
            if (find_word(f, t, "collate") < t)
                c = 0;
            else if (t == f + 1 && word(f, "null"))
                c = 6;
            else if (t == f + 1 && kind(f, tk::number))
                c = 5;
            else if (t == f + 1 && kind(f, tk::string))
                c = 4;
            else if (kind(f, tk::word) && t == f + 3 && kind(f + 1, tk::lparen) &&
                     (word(f, "user") || word(f, "database") || word(f, "version") || word(f, "current_user")))
                c = 3;
            else
                for (size_t k = f; k < t; ++k)
                    if ((kind(k, tk::word) && !kind(k + 1, tk::lparen)) || kind(k, tk::ident))
                        c = 2;
            return done(std::to_string(c));
        }
        if (w == "bit_and" || w == "bit_or" || w == "bit_xor")
        {
            // A BIGINT UNSIGNED of the 64 bits, all ones (AND) or none over no rows, as MySQL's.
            const size_t close_at = close;
            put("socketley_my_unsigned(coalesce(" + w + "(socketley_my_signed(", i);
            if (!emit(i + 2, close_at - 1))
                return false;
            put(std::string(")), ") + (w == "bit_and" ? "-1" : "0") + "))");
            i = close_at;
            return true;
        }
        if (w == "json_contains")
        {
            if (!with_args(2, 3))
                return false;
            const std::string doc = a.size() == 3 ? "jsonb_path_query_first((" + a[0] + ")::jsonb, (" + a[2] + ")::jsonpath)"
                                                  : "(" + a[0] + ")::jsonb";
            return done("(" + doc + " @> (" + a[1] + ")::jsonb)::int");
        }
        if (w == "json_length" || w == "json_keys")
        {
            if (!with_args(1, 2))
                return false;
            const std::string doc = a.size() == 2 ? "jsonb_path_query_first((" + a[0] + ")::jsonb, (" + a[1] + ")::jsonpath)"
                                                  : "(" + a[0] + ")::jsonb";
            return done("socketley_my_" + w + "(" + doc + ")");
        }
        if (w == "json_set" || w == "json_insert" || w == "json_replace" || w == "json_remove")
        {
            // Paths must be constants here; each pair (or path) one jsonb_set (or #-) around the last.
            const bool remove = w == "json_remove";
            if (!with_args(remove ? 2 : 3, 1000))
                return false;
            if (!remove && a.size() % 2 == 0)
                return syntax(i);
            std::string r = "(" + a[0] + ")::jsonb";
            for (size_t k = 1; k < a.size(); k += remove ? 1 : 2)
            {
                std::string path, pg;
                if (!kind(parts[k].first, tk::string) || parts[k].second != parts[k].first + 1 ||
                    !string_value(parts[k].first, path) || !json_path(path, pg))
                    return refuse(parts[k].first, std::string(w) + " with this path");
                if (remove)
                {
                    r = "(" + r + " #- " + quote_text(pg) + ")";
                    continue;
                }
                const bool lit = kind(parts[k + 1].first, tk::string) && parts[k + 1].second == parts[k + 1].first + 1;
                const std::string v = "coalesce(to_jsonb(" + (lit ? "(" + a[k + 1] + ")::text" : a[k + 1]) + "), 'null'::jsonb)";
                const std::string set = "jsonb_set(" + r + ", " + quote_text(pg) + ", " + v + ", " +
                                        (w == "json_replace" ? "false" : "true") + ")";
                r = w == "json_insert" ? "(CASE WHEN " + r + " #> " + quote_text(pg) + " IS NULL THEN " + set + " ELSE " + r + " END)"
                                       : set;
            }
            return done(r);
        }
        static constexpr std::string_view natives[] = {
            "elt", "make_set", "export_set", "insert", "quote", "soundex", "ord", "hex", "unhex", "conv", "bin", "oct",
            "format", "log2", "log10", "ln", "to_base64", "from_base64", "inet_aton", "inet_ntoa", "is_ipv4", "is_ipv6",
            "uuid_to_bin", "bin_to_uuid", "is_uuid", "bit_count", "charset", "last_day", "dayname", "monthname", "week",
            "yearweek", "to_days", "from_days", "makedate", "time_to_sec", "sec_to_time", "timediff", "time", "addtime",
            "subtime", "convert_tz", "time_format", "period_add", "period_diff", "get_lock", "release_lock", "is_free_lock", "is_used_lock", "release_all_locks"};
        if (std::find(std::begin(natives), std::end(natives), w) != std::end(natives))
            return plain("socketley_my_" + w);
        // Any other function by its name, folded as Postgres folds it.
        put(w + "(", i);
        if (!emit(i + 2, close - 1))
            return false;
        put(")");
        i = close;
        return true;
    }

    // GROUP_CONCAT([DISTINCT] e, ... [ORDER BY ...] [SEPARATOR 's']).
    bool group_concat(size_t& i, size_t close)
    {
        size_t from = i + 2;
        const size_t end = close - 1;
        bool distinct = false;
        if (word(from, "distinct"))
        {
            distinct = true;
            ++from;
        }
        size_t sep = find_word(from, end, "separator");
        std::string sep_text = "','";
        if (sep < end)
        {
            std::string v;
            if (!kind(sep + 1, tk::string) || !string_value(sep + 1, v))
                return syntax(sep + 1);
            sep_text = quote_text(v);
        }
        const size_t order = find_word(from, sep, "order");
        put("string_agg(", i);
        if (distinct)
            put("DISTINCT");
        const auto exprs = split(from, order);
        if (exprs.size() > 1)
            put("(");
        for (size_t k = 0; k < exprs.size(); ++k)
        {
            if (k)
                put("||");
            put("(");
            if (!emit(exprs[k].first, exprs[k].second))
                return false;
            put(")::text");
        }
        if (exprs.size() > 1)
            put(")");
        put(", " + sep_text);
        if (order < sep && !emit(order, sep))
            return false;
        put(")");
        i = close;
        return true;
    }

    // A type of CAST and CONVERT as Postgres names it.
    bool cast_type(size_t from, size_t to, std::string& out)
    {
        if (from >= to || !kind(from, tk::word))
            return syntax(from);
        const std::string& w = m_k[from].low;
        std::string args;
        if (kind(from + 1, tk::lparen))
            args = std::string(m_t.substr(m_k[from + 1].off, m_k[close_of(from + 1) - 1].off + 1 - m_k[from + 1].off));
        // SIGNED and UNSIGNED read any value as MySQL does: a text's leading digits, a number rounded, clamped.
        if (w == "signed" || w == "unsigned")
            out = "socketley_my_" + w;
        else if (w == "char" || w == "nchar" || w == "varchar")
            out = args.empty() ? "text" : "varchar" + args;
        else if (w == "binary")
            out = "bytea";
        else if (w == "datetime")
            out = "timestamp" + (args.empty() ? std::string("(0)") : args);
        else if (w == "date" || w == "time")
            out = w + (w == "time" && args.empty() ? "(0)" : args);
        else if (w == "decimal" || w == "numeric")
            out = "numeric" + (args.empty() ? std::string("(10,0)") : args);
        else if (w == "json")
            out = "jsonb";
        else if (w == "double" || w == "real")
            out = "double precision";
        else if (w == "float")
            out = "real";
        else if (w == "year")
            out = "int";
        else
            return refuse(from, "CAST to " + std::string(text(from)));
        return true;
    }

    bool cast(size_t& i, size_t close)
    {
        const bool conv = m_k[i].low == "convert";
        const size_t end = close - 1;
        size_t as = conv ? find_word(i + 2, end, "using") : find_word(i + 2, end, "as");
        if (conv && as < end)
        {
            // CONVERT(x USING utf8mb4): every string is UTF-8 here.
            put("(", i);
            if (!emit(i + 2, as))
                return false;
            put(")");
            i = close;
            return true;
        }
        if (conv)
        {
            const auto parts = split(i + 2, end);
            if (parts.size() != 2)
                return syntax(i);
            std::string ty;
            if (!cast_type(parts[1].first, parts[1].second, ty))
                return false;
            return cast_to(i, parts[0].first, parts[0].second, ty, close);
        }
        if (as >= end)
            return syntax(end);
        std::string ty;
        if (!cast_type(as + 1, end, ty))
            return false;
        return cast_to(i, i + 2, as, ty, close);
    }

    // A string cast takes the connection's collation, which COLLATE "default" names to the binder.
    bool cast_to(size_t& i, size_t from, size_t to, const std::string& ty, size_t close)
    {
        if (ty.starts_with("socketley_my_"))
        {
            put(ty + "(", i);
            if (!emit(from, to))
                return false;
            put(")");
            i = close;
            return true;
        }
        const bool str = ty == "text" || ty.starts_with("varchar");
        put(str ? "(CAST(" : "CAST(", i);
        if (!emit(from, to))
            return false;
        put("AS " + ty + (str ? ") COLLATE \"default\")" : ")"));
        i = close;
        return true;
    }

    // ── statements ───────────────────────────────────────────────────────────

    translated& begin_statement()
    {
        m_out.emplace_back();
        m_depth = 0;
        m_select_depth = -1;
        m_values = false;
        return m_out.back();
    }

    // A statement passed through with its words translated.
    bool plain_statement()
    {
        begin_statement();
        return emit(m_p, m_end);
    }

    // [schema.]table at m_p: both as written, and as Postgres' text.
    bool table_name(std::string& schema, std::string& table, std::string& pg)
    {
        std::string a;
        if (!name_of(m_p, a))
            return syntax(m_p);
        ++m_p;
        schema.clear();
        if (kind(m_p, tk::dot))
        {
            if (!name_of(m_p + 1, table))
                return syntax(m_p + 1);
            schema = a;
            m_p += 2;
        }
        else
            table = a;
        pg = (schema.empty() ? std::string() : quote_name(schema) + ".") + quote_name(table);
        return true;
    }

    bool statement()
    {
        const size_t s = m_p;
        if (kind(s, tk::lparen))
            return plain_statement();
        if (!kind(s, tk::word))
            return syntax(s);
        const std::string& w = m_k[s].low;
        if (w == "select" || w == "with" || w == "values" || w == "table")
            return select_();
        if (w == "do")
        {
            // DO e, ...: the values computed for what they do, none returned.
            begin_statement().discard = true;
            put("SELECT", s);
            return emit(s + 1, m_end);
        }
        if (w == "insert" || w == "replace")
            return insert_();
        if (w == "update")
            return update_();
        if (w == "delete")
            return delete_();
        if (w == "show")
            return show_();
        if (w == "describe" || w == "desc" || (w == "explain" && (kind(s + 1, tk::ident) || (kind(s + 1, tk::word) && !word(s + 1, "select") && !word(s + 1, "analyze") && !word(s + 1, "format") && !word(s + 1, "insert") && !word(s + 1, "update") && !word(s + 1, "delete") && !word(s + 1, "with")))))
            return describe_();
        if (w == "use")
        {
            translated& t = begin_statement();
            t.a = action::use;
            if (!name_of(s + 1, t.name) || s + 2 != m_end)
                return syntax(s + 1);
            return true;
        }
        if (w == "set")
            return set_();
        if (w == "create")
            return create_();
        if (w == "alter")
            return alter_();
        if (w == "drop")
            return drop_();
        if (w == "rename")
            return rename_();
        if (w == "explain" && !word(s + 1, "analyze") &&
            (!word(s + 1, "format") || (kind(s + 2, tk::op) && word(s + 3, "traditional"))))
        {
            // EXPLAIN of a statement answers with MySQL's table, which the database makes for the MySQL front.
            m_p = word(s + 1, "format") ? s + 4 : s + 1;
            const size_t n = m_out.size();
            if (!statement())
                return false;
            if (m_out.size() != n + 1)
                return refuse(s, "EXPLAIN of this statement");
            translated& t = m_out[n];
            static constexpr std::string_view head = "EXPLAIN (FORMAT MYSQL) ";
            t.sql.insert(0, head);
            for (auto& m : t.map)
                m.first += static_cast<uint32_t>(head.size());
            t.map.insert(t.map.begin(), {0, m_k[s].off});
            return true;
        }
        if (w == "truncate" || w == "begin" || w == "commit" || w == "rollback" || w == "savepoint" ||
            w == "release" || w == "explain" || w == "analyze" || w == "prepare" || w == "execute" ||
            w == "deallocate")
        {
            // ROLLBACK/COMMIT [WORK] [AND [NO] CHAIN] [[NO] RELEASE] read as Postgres reads them, less RELEASE.
            if ((w == "commit" || w == "rollback") && find_word(s, m_end, "release") < m_end &&
                !word(find_word(s, m_end, "release") - 1, "no"))
                return refuse(find_word(s, m_end, "release"), "COMMIT RELEASE");
            translated& t = begin_statement();
            if (w == "analyze" && word(s + 1, "table"))
            {
                // ANALYZE TABLE answers a row per table, as MySQL's: db.table, analyze, status, OK.
                t.report = false;
                put("ANALYZE", s);
                if (!emit(s + 2, m_end))
                    return false;
                std::string rows;
                for (const auto& [a, b] : split(s + 2, m_end))
                {
                    std::string x, y;
                    if (!name_of(a, x))
                        return syntax(a);
                    const bool dotted = b == a + 3 && kind(a + 1, tk::dot) && name_of(a + 2, y);
                    rows += std::string(rows.empty() ? "" : " UNION ALL ") + "SELECT " +
                            (dotted ? quote_text(x + "." + y) : "current_schema() || " + quote_text("." + x)) +
                            " AS \"Table\", 'analyze' AS \"Op\", 'status' AS \"Msg_type\", 'OK' AS \"Msg_text\"";
                }
                begin_statement().sql = rows;
                return true;
            }
            t.ddl = w == "truncate";
            if (w == "begin" || w == "commit" || w == "rollback" || w == "savepoint" || w == "release")
                return words(s, m_end);
            // The statement's own word is no name, whatever the keyword list says of it.
            put(text(s), s);
            if (!emit(s + 1, m_end))
                return false;
            // TRUNCATE starts AUTO_INCREMENT again.
            if (w == "truncate")
                put(" RESTART IDENTITY");
            return true;
        }
        if (w == "start")
        {
            begin_statement();
            if (word(s + 1, "transaction") && find_word(s, m_end, "consistent") < m_end)
            {
                // WITH CONSISTENT SNAPSHOT is what REPEATABLE READ's snapshot gives at the first statement.
                put("START TRANSACTION", s);
                return true;
            }
            return words(s, m_end);
        }
        if (w == "kill")
        {
            translated& t = begin_statement();
            t.a = action::kill;
            size_t j = s + 1;
            if (word(j, "query"))
            {
                t.query_only = true;
                ++j;
            }
            else if (word(j, "connection"))
                ++j;
            if (!kind(j, tk::number) || j + 1 != m_end)
                return syntax(j);
            t.id = std::strtoull(std::string(text(j)).c_str(), nullptr, 10);
            return true;
        }
        if (w == "flush")
        {
            // FLUSH PRIVILEGES, TABLES, LOGS ...: nothing is cached that it would drop.
            begin_statement().a = action::set;
            return true;
        }
        if (w == "lock" || w == "unlock")
            return refuse(s, "LOCK TABLES and UNLOCK TABLES");
        if (w == "grant" || w == "revoke")
            return refuse(s, "GRANT and REVOKE on MySQL accounts (accounts are --users lines)");
        // A statement of MySQL's not translated is refused as such; any other word is MySQL's syntax error.
        static constexpr std::string_view known[] = {
            "handler", "load", "call", "help", "check", "repair", "optimize", "checksum", "cache", "install",
            "uninstall", "reset", "purge", "change", "xa", "signal", "resignal", "get", "binlog", "import", "clone",
            "restart", "shutdown", "replace", "create", "alter", "drop", "prepare", "execute", "deallocate"};
        if (std::find(std::begin(known), std::end(known), w) != std::end(known))
            return refuse(s, "the statement " + std::string(text(s)));
        return syntax(s);
    }

    // A statement of keywords and names alone (COMMIT, SAVEPOINT a): its words as written, its names quoted.
    bool words(size_t a, size_t b)
    {
        for (size_t j = a; j < b; ++j)
        {
            std::string n;
            if (kind(j, tk::word))
                put(text(j), j);
            else if (name_of(j, n))
                put(quote_name(n), j);
            else
                return syntax(j);
        }
        return true;
    }

    // A user variable's name as a token spells it, without its @ and quotes, lower case.
    std::string user_var_name(size_t i) const
    {
        std::string n(text(i).substr(1));
        if (n.size() >= 2 && (n[0] == '\'' || n[0] == '"' || n[0] == '`'))
            n = n.substr(1, n.size() - 2);
        return lower(n);
    }

    bool select_()
    {
        translated& t = begin_statement();
        // SELECT ... INTO @a, @b: the row goes to those variables, not to the client.
        size_t into = m_end, into_end = m_end;
        int depth = 0;
        for (size_t j = m_p; j < m_end && into == m_end; ++j)
        {
            depth += kind(j, tk::lparen) ? 1 : kind(j, tk::rparen) ? -1 : 0;
            if (depth != 0 || !word(j, "into") || !kind(j + 1, tk::uservar))
                continue;
            into = j;
            size_t k = j + 1;
            for (;;)
            {
                t.into.push_back(user_var_name(k));
                if (!kind(k + 1, tk::comma) || !kind(k + 2, tk::uservar))
                    break;
                k += 2;
            }
            into_end = k + 1;
        }
        if (!emit(m_p, into) || !emit(into_end, m_end))
            return false;
        if (!cur().found_rows)
            return true;
        // The rows the same SELECT finds without its LIMIT, counted as FOUND_ROWS() answers them after.
        const size_t lim = find_word(m_p, m_end, "limit");
        std::string saved;
        saved.swap(cur().sql);
        const size_t mark = cur().map.size();
        const uint32_t params = cur().params;
        cur().params = 0;
        m_depth = 0;
        if (!emit(m_p, lim))
            return false;
        cur().count_sql = "SELECT count(*) FROM (" + cur().sql + ") AS found_rows";
        cur().sql.swap(saved);
        cur().map.resize(mark);
        cur().params = params;
        return true;
    }

    // INSERT|REPLACE [LOW_PRIORITY|DELAYED|HIGH_PRIORITY] [IGNORE] [INTO] t [(cols)] {VALUES|VALUE|SELECT|SET}
    // ... [AS alias[(cols)]] [ON DUPLICATE KEY UPDATE c = e, ...]
    bool insert_()
    {
        const size_t s = m_p;
        const bool replace = at("replace");
        begin_statement();
        ++m_p;
        bool ignore = false;
        while (accept("low_priority") || accept("delayed") || accept("high_priority"))
        {
        }
        if (accept("ignore"))
            ignore = true;
        accept("into");
        std::string schema, table, pg;
        if (!table_name(schema, table, pg))
            return false;
        put("INSERT INTO", s);
        put(pg);
        std::vector<std::string> cols;
        if (kind(m_p, tk::lparen) && !word(m_p + 1, "select") && !word(m_p + 1, "with"))
        {
            const size_t close = close_of(m_p);
            for (const auto& [a, b] : split(m_p + 1, close - 1))
            {
                std::string n;
                if (b != a + 1 || !name_of(a, n))
                    return syntax(a);
                cols.push_back(n);
            }
            put("(");
            for (size_t k = 0; k < cols.size(); ++k)
                put((k ? ", " : "") + quote_name(cols[k]));
            put(")");
            m_p = close;
        }
        size_t odku = m_end;
        for (size_t j = m_p; j + 3 < m_end; ++j)
            if (word(j, "on") && word(j + 1, "duplicate") && word(j + 2, "key") && word(j + 3, "update"))
            {
                odku = j;
                break;
            }
        size_t body_end = odku;
        std::string alias;
        if (accept("set"))
        {
            // INSERT ... SET a = 1, b = 2: one row of those columns.
            std::vector<std::string> names, values;
            for (const auto& [a, b] : split(m_p, body_end))
            {
                std::string n;
                if (b < a + 3 || !name_of(a, n) || !op(a + 1, "="))
                    return syntax(a);
                names.push_back(quote_name(n));
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(a + 2, b))
                    return false;
                values.emplace_back();
                values.back().swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
            }
            std::string n = "(", v = "VALUES (";
            for (size_t k = 0; k < names.size(); ++k)
            {
                n += (k ? ", " : "") + names[k];
                v += (k ? ", " : "") + values[k];
            }
            put(n + ")");
            put(v + ")");
        }
        else
        {
            if (at("value"))
            {
                put("VALUES", m_p);
                ++m_p;
            }
            // VALUES (...) AS new [(cols)]: the new row's alias in ON DUPLICATE KEY UPDATE.
            for (size_t j = m_p; j < body_end; ++j)
                if (word(j, "as") && j > m_p && kind(j - 1, tk::rparen) && odku < m_end)
                {
                    if (!name_of(j + 1, alias))
                        return syntax(j + 1);
                    body_end = j;
                    break;
                }
            if (!emit(m_p, body_end))
                return false;
        }
        if (replace)
        {
            // REPLACE: a row in the way of any unique key goes, and the new one stands in its place.
            std::vector<std::string> all;
            if (!m_cx.columns || !m_cx.columns(schema.empty() ? m_cx.schema : std::string_view(schema), table, all))
                return fail(s, "42P01", "relation \"" + table + "\" does not exist");
            put("ON CONFLICT DO UPDATE SET");
            for (size_t k = 0; k < all.size(); ++k)
                put((k ? ", " : "") + quote_name(all[k]) + " = EXCLUDED." + quote_name(all[k]));
        }
        else if (odku < m_end)
        {
            put("ON CONFLICT DO UPDATE SET", odku);
            m_values = true;
            m_alias = alias;
            bool first = true;
            for (const auto& [a, b] : split(odku + 4, m_end))
            {
                std::string n;
                size_t eq = a + 1;
                // A qualified target (t.c) names the inserted table's column.
                if (kind(a + 1, tk::dot))
                    eq = a + 3;
                if (!name_of(eq - 1, n) || !op(eq, "="))
                    return syntax(a);
                if (!std::exchange(first, false))
                    put(",");
                put(quote_name(n) + " =");
                if (!emit(eq + 1, b))
                    return false;
            }
            m_values = false;
            m_alias.clear();
        }
        else if (ignore)
            put("ON CONFLICT DO NOTHING");
        return true;
    }

    // The tables of a FROM list and the conditions of its inner joins, for DELETE and UPDATE over several tables.
    struct table_ref
    {
        std::string pg;      // [schema.]table AS alias
        std::string alias;   // as written: the alias, else the table's name
        std::string table_pg;
    };

    bool update_()
    {
        const size_t s = m_p;
        begin_statement();
        ++m_p;
        accept("low_priority");
        if (accept("ignore"))
            return refuse(m_p - 1, "UPDATE IGNORE");
        const size_t set = find_word(m_p, m_end, "set");
        if (set >= m_end)
            return syntax(m_end);
        const size_t where = find_word(set, m_end, "where");
        const size_t order = find_word(set, m_end, "order");
        const size_t lim = find_word(set, m_end, "limit");
        const size_t set_end = std::min({where, order, lim});
        // The first table is the one updated; the others, joined or listed, come in by FROM.
        std::string schema, table, pg;
        if (!table_name(schema, table, pg))
            return false;
        std::string alias;
        if (accept("as") || (kind(m_p, tk::word) && m_p < set && !at("join") && !at("inner") && !at("left") && !at("cross") && !at("straight_join")))
        {
            if (!name_of(m_p, alias))
                return syntax(m_p);
            ++m_p;
        }
        put("UPDATE", s);
        put(pg + (alias.empty() ? "" : " AS " + quote_name(alias)));
        put("SET");
        bool first = true;
        for (const auto& [a, b] : split(set + 1, set_end))
        {
            size_t eq = a + 1;
            if (kind(a + 1, tk::dot))
                eq = a + 3;
            std::string n;
            if (!name_of(eq - 1, n) || !op(eq, "="))
                return syntax(a);
            if (!std::exchange(first, false))
                put(",");
            put(quote_name(n) + " =");
            if (!emit(eq + 1, b))
                return false;
        }
        std::string join_cond;
        if (m_p < set)
        {
            // t1 JOIN t2 ON c | t1, t2: the rest is FROM, inner joins' conditions go to WHERE.
            put("FROM");
            if (!joins(m_p, set, join_cond))
                return false;
        }
        if (order < m_end || lim < m_end)
        {
            if (m_p < set)
                return refuse(order < m_end ? order : lim, "ORDER BY and LIMIT in an UPDATE of several tables");
            const std::string id = row_id(schema, table, {});
            put("WHERE " + id + " IN (SELECT " + id + " FROM " + pg + (alias.empty() ? "" : " AS " + quote_name(alias)));
            if (where < m_end && !emit(where, std::min(order, lim)))
                return false;
            if (!emit(std::min(order, lim), m_end))
                return false;
            put(")");
            return true;
        }
        if (where < m_end)
        {
            put("WHERE", where);
            if (!join_cond.empty())
                put(join_cond + " AND");
            put("(");
            if (!emit(where + 1, m_end))
                return false;
            put(")");
        }
        else if (!join_cond.empty())
            put("WHERE " + join_cond);
        return true;
    }

    // A list of tables joined by commas or inner joins: as FROM's text, the join conditions apart.
    bool joins(size_t from, size_t to, std::string& cond)
    {
        size_t j = from;
        bool first = true;
        while (j < to)
        {
            if (kind(j, tk::comma))
            {
                ++j;
                continue;
            }
            if (word(j, "inner") || word(j, "cross") || word(j, "straight_join") || word(j, "join"))
            {
                while (word(j, "inner") || word(j, "cross") || word(j, "straight_join") || word(j, "join"))
                    ++j;
                continue;
            }
            if (word(j, "left") || word(j, "right") || word(j, "natural") || word(j, "outer"))
                return refuse(j, "an outer join in a DELETE or UPDATE of several tables");
            // A table [AS alias] [ON cond | USING (...)].
            size_t e = j;
            while (e < to && !kind(e, tk::comma) && !word(e, "join") && !word(e, "inner") && !word(e, "cross") &&
                   !word(e, "left") && !word(e, "straight_join") && !word(e, "on"))
                ++e;
            if (!first)
                put(",");
            first = false;
            if (!emit(j, e))
                return false;
            if (word(e, "on"))
            {
                size_t c = e + 1;
                int depth = 0;
                while (c < to && !((kind(c, tk::comma) || word(c, "join") || word(c, "inner") || word(c, "cross") ||
                                    word(c, "left") || word(c, "straight_join")) && depth == 0))
                {
                    depth += m_k[c].k == tk::lparen ? 1 : m_k[c].k == tk::rparen ? -1 : 0;
                    ++c;
                }
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(e + 1, c))
                    return false;
                std::string piece;
                piece.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                cond += (cond.empty() ? "(" : " AND (") + piece + ")";
                e = c;
            }
            j = e;
        }
        return true;
    }

    // DELETE [LOW_PRIORITY] [QUICK] [IGNORE] FROM t [WHERE] [ORDER BY] [LIMIT]; DELETE t1[, t2] FROM refs [WHERE];
    // DELETE FROM t1[, t2] USING refs [WHERE].
    bool delete_()
    {
        const size_t s = m_p;
        ++m_p;
        while (accept("low_priority") || accept("quick"))
        {
        }
        if (accept("ignore"))
            return refuse(m_p - 1, "DELETE IGNORE");
        const size_t from = find_word(m_p, m_end, "from");
        if (from >= m_end)
            return syntax(m_end);
        std::vector<std::pair<size_t, size_t>> targets;
        size_t refs_from, refs_to;
        const size_t where = find_word(from, m_end, "where");
        const size_t order = find_word(from, m_end, "order");
        const size_t lim = find_word(from, m_end, "limit");
        const size_t tail = std::min({where, order, lim});
        if (from > m_p)
        {
            targets = split(m_p, from);
            refs_from = from + 1;
            refs_to = tail;
        }
        else
        {
            const size_t using_ = find_word(from, tail, "using");
            if (using_ < tail)
            {
                targets = split(from + 1, using_);
                refs_from = using_ + 1;
                refs_to = tail;
            }
            else
            {
                // The one-table DELETE.
                translated& t = begin_statement();
                (void)t;
                m_p = from + 1;
                std::string schema, table, pg;
                if (!table_name(schema, table, pg))
                    return false;
                std::string alias;
                if (accept("as") || (kind(m_p, tk::word) && m_p < tail))
                {
                    if (!name_of(m_p, alias))
                        return syntax(m_p);
                    ++m_p;
                }
                const std::string named = pg + (alias.empty() ? "" : " AS " + quote_name(alias));
                put("DELETE FROM", s);
                put(named);
                if (order < m_end || lim < m_end)
                {
                    const std::string id = row_id(schema, table, {});
                    put("WHERE " + id + " IN (SELECT " + id + " FROM " + named);
                    if (!emit(where < m_end ? where : tail, m_end))
                        return false;
                    put(")");
                    return true;
                }
                return emit(m_p, m_end);
            }
        }
        if (order < m_end || lim < m_end)
            return refuse(std::min(order, lim), "ORDER BY and LIMIT in a DELETE of several tables");
        // Several tables: each target's rows by their ctid from one SELECT over the references.
        std::string cond;
        std::string refs;
        {
            begin_statement();
            if (!joins(refs_from, refs_to, cond))
                return false;
            refs = cur().sql;
            m_out.pop_back();
        }
        std::string where_text;
        if (where < m_end)
        {
            begin_statement();
            if (!emit(where + 1, m_end))
                return false;
            where_text = cur().sql;
            m_out.pop_back();
        }
        std::string filter = cond;
        if (!where_text.empty())
            filter += (filter.empty() ? "(" : " AND (") + where_text + ")";
        translated& t = begin_statement();
        // The target named by an alias of the references is that reference's table.
        std::vector<std::pair<std::string, std::string>> deleted;   // (alias as Postgres reads it, table)
        std::vector<std::string> ids;   // each target's row_id
        for (const auto& [a, b] : targets)
        {
            std::string n;
            if (!name_of(a, n))
                return syntax(a);
            size_t k = a + 1;
            if (kind(k, tk::dot) && word(k + 1, "*"))
                k += 2;
            std::string table_pg;
            // The table behind alias `n` among the references.
            for (size_t j = refs_from; j < refs_to; ++j)
            {
                std::string x;
                if (!name_of(j, x))
                    continue;
                size_t al = j + 1;
                std::string sch;
                std::string tb = x;
                if (kind(j + 1, tk::dot) && name_of(j + 2, tb))
                {
                    sch = x;
                    al = j + 3;
                }
                if (word(al, "as"))
                    ++al;
                std::string alias;
                const bool has_alias = name_of(al, alias) && !word(al, "join") && !word(al, "on") &&
                                       !word(al, "inner") && !word(al, "where") && !word(al, "cross");
                if ((has_alias && alias == n) || (!has_alias && tb == n))
                {
                    table_pg = (sch.empty() ? std::string() : quote_name(sch) + ".") + quote_name(tb);
                    ids.push_back(row_id(sch, tb, {}));
                    break;
                }
            }
            if (table_pg.empty())
                return fail(a, "42P01", "Unknown table '" + n + "' in MULTI DELETE");
            deleted.emplace_back(quote_name(n), table_pg);
        }
        // Each target's rows as their key (or ctid), a row value per target: (a, b) as a ROW, ctid as itself.
        std::string sel = "SELECT ";
        for (size_t k = 0; k < deleted.size(); ++k)
        {
            std::string q = ids[k];
            if (q.front() == '(')
            {
                std::string r = "ROW(";
                bool first = true;
                for (size_t at = 1; at < q.size() - 1;)
                {
                    size_t end = q.find(", ", at);
                    if (end == std::string::npos)
                        end = q.size() - 1;
                    r += (std::exchange(first, false) ? "" : ", ") + deleted[k].first + "." + q.substr(at, end - at);
                    at = end + 2;
                }
                q = r + ")";
            }
            else
                q = deleted[k].first + "." + q;
            sel += (k ? ", " : "") + q + " AS c" + std::to_string(k);
        }
        sel += " FROM " + refs + (filter.empty() ? "" : " WHERE " + filter);
        std::string sql = "WITH found AS (" + sel + ")";
        const auto target = [&](size_t k) {
            const std::string& id = ids[k];
            return " WHERE " + (id.front() == '(' ? "ROW" + id : id) + " IN (SELECT c" + std::to_string(k) + " FROM found)";
        };
        for (size_t k = 0; k + 1 < deleted.size(); ++k)
            sql += ", d" + std::to_string(k) + " AS (DELETE FROM " + deleted[k].second + target(k) + " RETURNING 1)";
        const size_t last = deleted.size() - 1;
        sql += " DELETE FROM " + deleted[last].second + target(last);
        t.sql = sql;
        t.map.emplace_back(0, m_k[s].off);
        return true;
    }

    bool describe_()
    {
        translated& t = begin_statement();
        t.a = action::show;
        t.show.k = show_what::kind::columns;
        m_p = m_p + 1;
        std::string pg;
        if (!table_name(t.show.schema, t.show.table, pg))
            return false;
        if (m_p < m_end)
        {
            if (kind(m_p, tk::string))
            {
                t.show.has_like = string_value(m_p, t.show.like);
                ++m_p;
            }
            else if (name_of(m_p, t.show.column))
                ++m_p;
        }
        return m_p == m_end || syntax(m_p);
    }

    // SHOW ... [FROM|IN db] [LIKE 'p' | WHERE cond]
    bool show_()
    {
        translated& t = begin_statement();
        t.a = action::show;
        show_what& w = t.show;
        ++m_p;
        if (accept("full"))
            w.full = true;
        if (accept("global"))
            w.global = true;
        else
            accept("session");
        using K = show_what::kind;
        if (accept("databases") || accept("schemas"))
            w.k = K::databases;
        else if (accept("tables"))
            w.k = K::tables;
        else if (accept("columns") || accept("fields"))
        {
            w.k = K::columns;
            if (!accept("from") && !accept("in"))
                return syntax(m_p);
            std::string pg;
            if (!table_name(w.schema, w.table, pg))
                return false;
        }
        else if (accept("index") || accept("indexes") || accept("keys"))
        {
            w.k = K::index;
            if (!accept("from") && !accept("in"))
                return syntax(m_p);
            std::string pg;
            if (!table_name(w.schema, w.table, pg))
                return false;
        }
        else if (accept("create"))
        {
            if (accept("table"))
                w.k = K::create_table;
            else if (accept("view"))
                w.k = K::create_view;
            else if (accept("database") || accept("schema"))
            {
                w.k = K::create_database;
                if (accept("if"))
                {
                    if (!accept("not") || !accept("exists"))
                        return syntax(m_p);
                }
                if (!name_of(m_p, w.schema))
                    return syntax(m_p);
                ++m_p;
                return m_p == m_end || syntax(m_p);
            }
            else
                return refuse(m_p, "this SHOW CREATE");
            std::string pg;
            if (!table_name(w.schema, w.table, pg))
                return false;
            return m_p == m_end || syntax(m_p);
        }
        else if (accept("variables"))
            w.k = K::variables;
        else if (accept("status"))
            w.k = K::status;
        else if (at("warnings") || at("errors"))
        {
            w.k = at("warnings") ? K::warnings : K::errors;
            ++m_p;
            return m_p == m_end || (accept("limit") && m_p < m_end) || syntax(m_p);
        }
        else if (at("count") && kind(m_p + 1, tk::lparen))
        {
            const size_t close = close_of(m_p + 1);
            w.k = word(close, "warnings") ? K::count_warnings : K::count_errors;
            m_p = close + 1;
            return m_p == m_end || syntax(m_p);
        }
        else if (accept("table"))
        {
            if (!accept("status"))
                return syntax(m_p);
            w.k = K::table_status;
        }
        else if (accept("processlist"))
            w.k = K::processlist;
        // SHOW REPLICA STATUS, its older name, and MariaDB's SHOW ALL SLAVES STATUS: this server replicates from no
        // source, so the answer has the columns and no row, as MySQL's on a server that is no replica.
        else if (at("replica") || at("slave") || (at("all") && word(m_p + 1, "slaves")))
        {
            m_p += at("all") ? 2 : 1;
            if (!accept("status"))
                return syntax(m_p);
            w.k = K::replica_status;
            return m_p == m_end || syntax(m_p);
        }
        else if (accept("engines") || (accept("storage") && accept("engines")))
            w.k = K::engines;
        else if (accept("collation"))
            w.k = K::collation;
        else if ((accept("character") && accept("set")) || accept("charset"))
            w.k = K::charset;
        else if (accept("grants"))
        {
            w.k = K::grants;
            return true;
        }
        else if (accept("triggers"))
            w.k = K::triggers;
        else
            return refuse(m_p, "SHOW " + std::string(m_p < m_end ? text(m_p) : ""));
        if (accept("from") || accept("in"))
        {
            if (!name_of(m_p, w.schema))
                return syntax(m_p);
            ++m_p;
        }
        if (accept("like"))
        {
            if (!kind(m_p, tk::string) || !string_value(m_p, w.like))
                return syntax(m_p);
            w.has_like = true;
            ++m_p;
        }
        else if (at("where"))
        {
            const size_t from = m_p + 1;
            std::string saved;
            saved.swap(cur().sql);
            if (!emit(from, m_end))
                return false;
            w.where.swap(cur().sql);
            cur().sql.swap(saved);
            cur().map.clear();
            m_p = m_end;
        }
        return m_p == m_end || syntax(m_p);
    }

    // SET [GLOBAL|SESSION|LOCAL|PERSIST] name = v, @x = v, @@[scope.]name = v, NAMES 'cs' [COLLATE 'c'],
    // CHARACTER SET cs, [SESSION] TRANSACTION ...
    bool set_()
    {
        const size_t s = m_p;
        ++m_p;
        if (at("transaction") || ((at("session") || at("global") || at("local")) && word(m_p + 1, "transaction")))
        {
            const bool session = at("session") || at("local");
            const bool global = at("global");
            if (session || global)
                ++m_p;
            if (global)
                return refuse(s, "SET GLOBAL");
            begin_statement();
            // SET TRANSACTION is for the next transaction, as Postgres' is for the one it stands in.
            put(session ? "SET SESSION CHARACTERISTICS AS" : "SET SESSION CHARACTERISTICS AS", s);
            return emit(m_p, m_end);
        }
        translated& t = begin_statement();
        t.a = action::set;
        for (const auto& [a, b] : split(m_p, m_end))
        {
            set_item it;
            size_t j = a;
            if (word(j, "names") || (word(j, "character") && word(j + 1, "set")) || word(j, "charset"))
            {
                j += word(j, "character") ? 2 : 1;
                it.name = "names";
                std::string cs;
                if (word(j, "default"))
                    cs = "utf8mb4";
                else if (kind(j, tk::string))
                    string_value(j, cs);
                else if (!name_of(j, cs))
                    return syntax(j);
                cs = lower(cs);
                if (word(j + 1, "collate"))
                {
                    std::string coll;
                    if (kind(j + 2, tk::string))
                        string_value(j + 2, coll);
                    else if (!name_of(j + 2, coll))
                        return syntax(j + 2);
                    cs += " collate " + lower(coll);
                }
                it.expr = quote_text(cs);
                t.sets.push_back(std::move(it));
                continue;
            }
            if (word(j, "global") || word(j, "persist") || word(j, "persist_only"))
                return refuse(j, "SET GLOBAL");
            if (word(j, "session") || word(j, "local"))
                ++j;
            if (kind(j, tk::uservar))
            {
                it.s = set_item::scope::user;
                std::string n(text(j).substr(1));
                if (n.size() >= 2 && (n[0] == '\'' || n[0] == '"' || n[0] == '`'))
                    n = n.substr(1, n.size() - 2);
                it.name = lower(n);
                ++j;
            }
            else if (kind(j, tk::sysvar))
            {
                std::string_view n = text(j).substr(2);
                if (const size_t dot = n.find('.'); dot != std::string_view::npos)
                {
                    if (lower(n.substr(0, dot)) == "global")
                        return refuse(j, "SET GLOBAL");
                    n.remove_prefix(dot + 1);
                }
                it.name = lower(n);
                ++j;
            }
            else
            {
                std::string n;
                if (!name_of(j, n))
                    return syntax(j);
                it.name = lower(n);
                ++j;
                // A dotted name (SET a.b = 1) is one name.
                while (kind(j, tk::dot) && name_of(j + 1, n))
                {
                    it.name += "." + lower(n);
                    j += 2;
                }
            }
            if (!(op(j, "=") || op(j, ":=") || word(j, "to")))
                return syntax(j);
            ++j;
            if (word(j, "default") && j + 1 == b)
                it.expr.clear();
            else
            {
                // ON and OFF of a system variable are words, not names.
                if (it.s != set_item::scope::user && j + 1 == b && kind(j, tk::word) &&
                    ast::keyword_class(m_k[j].low) == ast::kw_class::none)
                    it.expr = quote_text(m_k[j].low);
                else if (it.s != set_item::scope::user && j + 1 == b && (word(j, "on") || word(j, "off")))
                    it.expr = quote_text(m_k[j].low);
                else
                {
                    std::string saved;
                    saved.swap(cur().sql);
                    if (!emit(j, b))
                        return false;
                    it.expr.swap(cur().sql);
                    cur().sql.swap(saved);
                    cur().map.clear();
                }
            }
            t.sets.push_back(std::move(it));
        }
        return true;
    }

    bool create_()
    {
        const size_t s = m_p;
        ++m_p;
        accept("or");
        if (word(m_p - 1, "or"))
        {
            if (!accept("replace"))
                return syntax(m_p);
        }
        const bool temporary = accept("temporary");
        if (accept("database") || accept("schema"))
        {
            translated& t = begin_statement();
            t.ddl = true;
            put("CREATE SCHEMA", s);
            if (accept("if"))
            {
                if (!accept("not") || !accept("exists"))
                    return syntax(m_p);
                put("IF NOT EXISTS");
            }
            std::string n;
            if (!name_of(m_p, n))
                return syntax(m_p);
            put(quote_name(n), m_p);
            // [DEFAULT] CHARACTER SET / COLLATE / ENCRYPTION: every database is UTF-8.
            return true;
        }
        if (accept("table"))
            return create_table(s, temporary);
        bool unique = false;
        if (accept("unique"))
            unique = true;
        else if (accept("fulltext") || accept("spatial"))
            return refuse(m_p - 1, "FULLTEXT and SPATIAL indexes");
        if (accept("index"))
        {
            std::string key;
            if (!name_of(m_p, key))
                return syntax(m_p);
            ++m_p;
            if (accept("using"))
                ++m_p;
            if (!accept("on"))
                return syntax(m_p);
            std::string schema, table, pg;
            if (!table_name(schema, table, pg))
                return false;
            if (!kind(m_p, tk::lparen))
                return syntax(m_p);
            const size_t close = close_of(m_p);
            translated& t = begin_statement();
            t.ddl = true;
            put(std::string("CREATE ") + (unique ? "UNIQUE " : "") + "INDEX " + quote_name(table + "." + key) + " ON " + pg, s);
            return index_columns(m_p, close);
        }
        if (accept("view") || accept("algorithm") || accept("definer") || accept("sql"))
        {
            m_p = s;
            begin_statement();
            cur().ddl = true;
            return emit(s, m_end);
        }
        if (accept("user") || accept("role"))
            return refuse(s, "CREATE USER (accounts are --users lines)");
        if (accept("trigger") || accept("procedure") || accept("function") || accept("event"))
            return refuse(s, "CREATE " + std::string(text(m_p - 1)) + " in MySQL's dialect");
        return refuse(s, "this CREATE");
    }

    // ( col[(len)] [ASC|DESC], ... ) of an index, the lengths dropped: the whole value is the key.
    // The lower-case column names of the key list opening at `open`, an expression as an empty name.
    std::vector<std::string> key_names(size_t open)
    {
        std::vector<std::string> names;
        for (const auto& [a, b] : split(open + 1, close_of(open) - 1))
        {
            std::string n;
            names.push_back(kind(a, tk::lparen) || !name_of(a, n) ? std::string() : lower(n));
        }
        return names;
    }

    bool index_columns(size_t open, size_t close)
    {
        put("(");
        bool first = true;
        for (const auto& [a, b] : split(open + 1, close - 1))
        {
            if (!first)
                put(",");
            first = false;
            std::string n;
            if (kind(a, tk::lparen))
            {
                if (!emit(a, b))
                    return false;
                continue;
            }
            if (!name_of(a, n))
                return syntax(a);
            put(quote_name(n), a);
            size_t j = a + 1;
            if (kind(j, tk::lparen))
                j = close_of(j);
            if (word(j, "asc") || word(j, "desc"))
            {
                put(text(j), j);
                ++j;
            }
            if (j != b)
                return syntax(j);
        }
        put(")");
        return true;
    }

    // A column definition [a, b): its Postgres text, and what MySQL declared of it.
    bool column_def(size_t a, size_t b, const std::string& table, bool table_ci, std::string& out, column_extra& x,
                    std::vector<std::string>& after)
    {
        if (!name_of(a, x.name))
            return syntax(a);
        size_t j = a + 1;
        // The type runs to the first attribute word.
        const size_t ts = j;
        if (!kind(j, tk::word))
            return syntax(j);
        ++j;
        if (kind(j, tk::lparen))
            j = close_of(j);
        while (word(j, "unsigned") || word(j, "signed") || word(j, "zerofill") || word(j, "precision") ||
               word(j, "varying"))
            ++j;
        std::string mtype(m_t.substr(m_k[ts].off, m_k[j - 1].off + m_k[j - 1].len - m_k[ts].off));
        std::string pgt;
        if (!declared_type(mtype, pgt, x))
            return refuse(ts, "the column type " + mtype);
        // The type goes in once the collation is known, after the attributes.
        out.clear();
        bool text_type = x.ci;
        x.ci = text_type && table_ci;
        bool primary = false;
        while (j < b)
        {
            if (word(j, "not") && word(j + 1, "null"))
            {
                out += " NOT NULL";
                j += 2;
            }
            else if (word(j, "null"))
            {
                out += " NULL";
                ++j;
            }
            else if (word(j, "default"))
            {
                ++j;
                size_t e = j + 1;
                if (kind(j, tk::lparen))
                    e = close_of(j);
                else if (kind(j, tk::word) && kind(j + 1, tk::lparen))
                    e = close_of(j + 1);
                else if (op(j, "-") || op(j, "+"))
                    e = j + 2;
                // DEFAULT CURRENT_TIMESTAMP of a datetime is the local time, without a zone.
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(j, e))
                    return false;
                std::string d;
                d.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                if (pgt.starts_with("timestamptz") && d.starts_with("LOCALTIMESTAMP"))
                    d = "CURRENT_TIMESTAMP" + d.substr(14);
                out += " DEFAULT " + d;
                x.default_sql = d;
                j = e;
            }
            else if (word(j, "auto_increment"))
            {
                x.auto_increment = true;
                out += " GENERATED BY DEFAULT AS IDENTITY";
                ++j;
            }
            else if (word(j, "primary") && word(j + 1, "key"))
            {
                primary = true;
                j += 2;
            }
            else if (word(j, "unique"))
            {
                after.push_back("CREATE UNIQUE INDEX " + quote_name(table + "." + x.name) + " ON %T (" +
                                quote_name(x.name) + ")");
                j += word(j + 1, "key") ? 2 : 1;
            }
            else if (word(j, "key"))
            {
                primary = true;
                ++j;
            }
            else if (word(j, "comment"))
            {
                std::string c;
                if (!kind(j + 1, tk::string) || !string_value(j + 1, c))
                    return syntax(j + 1);
                after.push_back("COMMENT ON COLUMN %T." + quote_name(x.name) + " IS " + quote_text(c));
                j += 2;
            }
            else if (word(j, "collate") || word(j, "character") || word(j, "charset"))
            {
                j += word(j, "character") ? 2 : 1;
                std::string c;
                if (kind(j, tk::string))
                    string_value(j, c);
                else
                    name_of(j, c);
                c = lower(c);
                if (c.ends_with("_bin") || c == "binary")
                    x.ci = false;
                else if (c.ends_with("_ci") && text_type)
                    x.ci = true;
                ++j;
            }
            else if (word(j, "on") && word(j + 1, "update"))
            {
                // ON UPDATE CURRENT_TIMESTAMP[(p)]: on a datetime or timestamp, at the column's own precision.
                x.on_update_now = true;
                j += 2;
                const size_t e = kind(j, tk::word) && kind(j + 1, tk::lparen) ? close_of(j + 1) : j + 1;
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(j, e))
                    return false;
                std::string d;
                d.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                const size_t paren = mtype.find('(');
                const std::string fsp = paren == std::string::npos ? "0" : mtype.substr(paren + 1, mtype.find(')') - paren - 1);
                if (!pgt.starts_with("timestamp") || d != "LOCALTIMESTAMP(" + fsp + ")")
                {
                    fail(ts - 1, "MY1294", "Invalid ON UPDATE clause for '" + x.name + "' column");
                    m_err.detail = "HY000";
                    return false;
                }
                if (pgt.starts_with("timestamptz"))
                    d = "CURRENT_TIMESTAMP" + d.substr(14);
                out += " ON UPDATE " + d;
                x.on_update_sql = d;
                j = e;
            }
            else if (word(j, "invisible") || word(j, "visible"))
                ++j;
            else if (word(j, "column_format") || word(j, "storage") || word(j, "srid"))
                j += 2;
            else if (word(j, "generated") || word(j, "as"))
            {
                if (word(j, "generated"))
                {
                    if (!word(j + 1, "always") || !word(j + 2, "as"))
                        return syntax(j);
                    j += 2;
                }
                if (!kind(j + 1, tk::lparen))
                    return syntax(j + 1);
                const size_t close = close_of(j + 1);
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(j + 1, close))
                    return false;
                std::string g;
                g.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                j = close;
                if (word(j, "virtual"))
                    return refuse(j, "a VIRTUAL generated column");
                if (word(j, "stored"))
                    ++j;
                out += " GENERATED ALWAYS AS " + g + " STORED";
            }
            else if (word(j, "references"))
            {
                // A column's own REFERENCES makes no foreign key in MySQL: InnoDB reads and drops it.
                j = b;
            }
            else if (word(j, "check") || word(j, "constraint"))
            {
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!emit(j, b))
                    return false;
                std::string c;
                c.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                out += " " + c;
                j = b;
            }
            else
                return syntax(j);
        }
        const bool ci = x.ci;
        if (!declared_type(mtype, pgt, x, ci))
            return refuse(ts, "the column type " + mtype);
        x.ci = ci;
        if (!x.domain.name.empty())
            cur().domains.push_back(x.domain);
        out = quote_name(x.name) + " " + pgt + out;
        if (primary)
            after.insert(after.begin(), "\x01" + quote_name(x.name));
        if (x.type.starts_with("enum("))
        {
            // Its values, as MySQL holds an ENUM to them.
            out += " CHECK (" + quote_name(x.name) + " IN " + x.type.substr(4) + ")";
        }
        return true;
    }

    bool create_table(size_t s, bool temporary)
    {
        translated& t = begin_statement();
        t.ddl = true;
        bool if_not = false;
        if (accept("if"))
        {
            if (!accept("not") || !accept("exists"))
                return syntax(m_p);
            if_not = true;
        }
        std::string pg;
        if (!table_name(t.table_schema, t.table, pg))
            return false;
        const std::string head = std::string("CREATE ") + (temporary ? "TEMPORARY " : "") + "TABLE " +
                                 (if_not ? "IF NOT EXISTS " : "") + pg;
        if (accept("like") || (kind(m_p, tk::lparen) && word(m_p + 1, "like")))
        {
            const bool paren = kind(m_p - 1, tk::lparen) || kind(m_p, tk::lparen);
            if (kind(m_p, tk::lparen))
                m_p += 2;
            std::string sch, tb, other;
            if (!table_name(sch, tb, other))
                return false;
            if (paren && !kind(m_p, tk::rparen))
                return syntax(m_p);
            put(head + " (LIKE " + other + " INCLUDING ALL)", s);
            return true;
        }
        if (!kind(m_p, tk::lparen))
        {
            if (accept("as") || at("select"))
            {
                put(head + " AS", s);
                return emit(m_p, m_end);
            }
            return syntax(m_p);
        }
        const size_t close = close_of(m_p);
        // Table options decide the text columns' collation before the columns are read.
        bool table_ci = true;
        uint64_t ai = 0;
        std::string table_comment;
        for (size_t j = close; j < m_end;)
        {
            if (word(j, "default") || kind(j, tk::comma))
            {
                ++j;
                continue;
            }
            std::string opt;
            size_t v = j + 1;
            if (word(j, "character") && word(j + 1, "set"))
            {
                opt = "charset";
                v = j + 2;
            }
            else if (kind(j, tk::word))
                opt = m_k[j].low;
            else
                return syntax(j);
            if (op(v, "="))
                ++v;
            if (opt == "partition")
                return refuse(j, "PARTITION BY");
            if (opt == "as" || opt == "select" || opt == "ignore" || opt == "replace")
                return refuse(j, "CREATE TABLE ... SELECT with a column list");
            std::string val;
            if (kind(v, tk::string))
                string_value(v, val);
            else
                val.assign(v < m_end ? text(v) : "");
            val = lower(val);
            if (opt == "collate" && (val.ends_with("_bin") || val == "binary"))
                table_ci = false;
            else if (opt == "charset" && val == "binary")
                table_ci = false;
            else if (opt == "auto_increment")
                ai = std::strtoull(val.c_str(), nullptr, 10);
            else if (opt == "comment" && kind(v, tk::string))
                string_value(v, table_comment);
            j = v + 1;
        }
        t.auto_increment = ai;
        size_t fks = 0;
        std::string body;
        std::vector<std::string> after;
        std::string primary;
        // The column lists of the table's keys, and of its foreign keys with the name MySQL gives their index.
        std::vector<std::vector<std::string>> keys;
        std::vector<std::pair<std::string, std::vector<std::string>>> fk_keys;
        std::unordered_set<std::string> named_fks;
        for (const auto& [a, b] : split(m_p + 1, close - 1))
        {
            if ((word(a, "primary") && word(a + 1, "key")) ||
                (word(a, "constraint") && (word(a + 2, "primary") || word(a + 1, "primary"))))
            {
                size_t j = a;
                if (word(j, "constraint"))
                    j += word(j + 1, "primary") ? 1 : 2;
                j += 2;
                if (word(j, "using"))
                    j += 2;
                if (!kind(j, tk::lparen))
                    return syntax(j);
                keys.push_back(key_names(j));
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!index_columns(j, close_of(j)))
                    return false;
                primary.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                continue;
            }
            const bool unique = word(a, "unique") || (word(a, "constraint") && (word(a + 1, "unique") || word(a + 2, "unique")));
            if (unique || word(a, "key") || word(a, "index"))
            {
                size_t j = a;
                if (word(j, "constraint"))
                {
                    if (!word(j + 1, "unique"))
                        ++j;
                    ++j;
                }
                ++j;   // UNIQUE | KEY | INDEX
                if (unique && (word(j, "key") || word(j, "index")))
                    ++j;
                std::string key;
                if (!kind(j, tk::lparen))
                {
                    if (!name_of(j, key))
                        return syntax(j);
                    ++j;
                }
                if (word(j, "using"))
                    j += 2;
                if (!kind(j, tk::lparen))
                    return syntax(j);
                if (key.empty())
                {
                    // MySQL names a key by its first column.
                    if (!name_of(j + 1, key))
                        return syntax(j + 1);
                }
                keys.push_back(key_names(j));
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                if (!index_columns(j, close_of(j)))
                    return false;
                std::string cols;
                cols.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                after.push_back(std::string("CREATE ") + (unique ? "UNIQUE " : "") + "INDEX " +
                                quote_name(t.table + "." + key) + " ON %T " + cols);
                continue;
            }
            if (word(a, "fulltext") || word(a, "spatial"))
                return refuse(a, "FULLTEXT and SPATIAL indexes");
            if (word(a, "constraint") || word(a, "foreign") || word(a, "check"))
            {
                // FOREIGN KEY [index] (cols): MySQL names the constraint <table>_ibfk_<n>; the index name goes.
                const bool named = word(a, "constraint") && !word(a + 1, "foreign") && !word(a + 1, "check");
                const size_t fk = named ? a + 2 : word(a, "constraint") ? a + 1 : a;
                const bool foreign = word(fk, "foreign") && word(fk + 1, "key");
                std::string saved;
                saved.swap(cur().sql);
                const size_t mark = cur().map.size();
                bool ok = true;
                if (foreign)
                {
                    std::string name;
                    if (named)
                        name_of(a + 1, name);
                    else
                        name = t.table + "_ibfk_" + std::to_string(++fks);
                    put("CONSTRAINT " + quote_name(name) + " FOREIGN KEY", fk);
                    const size_t cols = kind(fk + 2, tk::lparen) ? fk + 2 : fk + 3;
                    // Its index is named by the constraint, else by the index name given, else by its first column.
                    std::string index;
                    if (named)
                    {
                        index = name;
                        named_fks.insert(name);
                    }
                    else if (cols == fk + 3)
                        name_of(fk + 2, index);
                    fk_keys.emplace_back(std::move(index), key_names(cols));
                    if (fk_keys.back().first.empty() && !fk_keys.back().second.empty())
                        fk_keys.back().first = fk_keys.back().second[0];
                    ok = emit(cols, b);
                }
                else
                    ok = emit(a, b);
                if (!ok)
                    return false;
                std::string c;
                c.swap(cur().sql);
                cur().sql.swap(saved);
                cur().map.resize(mark);
                if (foreign && !m_cx.fk_checks)
                    after.push_back("\x02" "ALTER TABLE %T ADD " + c + " NOT VALID");
                else
                    body += (body.empty() ? "" : ", ") + c;
                continue;
            }
            column_extra x;
            std::string def;
            std::vector<std::string> col_after;
            if (!column_def(a, b, t.table, table_ci, def, x, col_after))
                return false;
            for (std::string& c : col_after)
            {
                if (c[0] == '\x01' || c.starts_with("CREATE UNIQUE INDEX"))
                    keys.push_back({lower(x.name)});
                if (c[0] == '\x01')
                    primary = "(" + c.substr(1) + ")";
                else
                    after.push_back(std::move(c));
            }
            body += (body.empty() ? "" : ", ") + def;
            t.columns.push_back(std::move(x));
        }
        // InnoDB indexes a foreign key's columns where no key starts with them.
        for (auto& [index, cols] : fk_keys)
        {
            const bool covered = std::any_of(keys.begin(), keys.end(), [&cols](const auto& k) {
                return k.size() >= cols.size() && std::equal(cols.begin(), cols.end(), k.begin());
            });
            if (covered || index.empty())
                continue;
            // Of foreign keys over the same columns, MySQL names the index by the one with a constraint name.
            for (const auto& [n, c] : fk_keys)
                if (c == cols && named_fks.contains(n))
                {
                    index = n;
                    break;
                }
            std::string list;
            for (const std::string& c : cols)
                list += (list.empty() ? "" : ", ") + quote_name(c);
            after.push_back("CREATE INDEX " + quote_name(t.table + "." + index) + " ON %T (" + list + ")");
            keys.push_back(std::move(cols));
        }
        if (!primary.empty())
            body += ", CONSTRAINT " + quote_name(t.table + ".PRIMARY") + " PRIMARY KEY " + primary;
        t.sql = head + " (" + body + ")";
        t.map.emplace_back(0, m_k[s].off);
        for (std::string& a : after)
        {
            if (const size_t at = a.find("%T"); at != std::string::npos)
                a.replace(at, 2, pg);
            m_out.emplace_back();
            m_out.back().fk_pending = m_out.back().ddl = a[0] == '\x02';
            m_out.back().sql = a[0] == '\x02' ? a.substr(1) : std::move(a);
            m_out.back().report = false;
            m_out.back().map.emplace_back(0, m_k[s].off);
        }
        if (!table_comment.empty())
        {
            m_out.emplace_back();
            m_out.back().sql = "COMMENT ON TABLE " + pg + " IS " + quote_text(table_comment);
            m_out.back().report = false;
        }
        return true;
    }

    // ALTER TABLE t spec, ...: each spec a statement of its own, all but the first unreported.
    bool alter_()
    {
        const size_t s = m_p;
        ++m_p;
        if (accept("database") || accept("schema"))
        {
            // Character sets and collations of a database: every database is UTF-8.
            begin_statement().a = action::set;
            return true;
        }
        if (!accept("table"))
            return refuse(s, "this ALTER");
        std::string schema, table, pg;
        if (!table_name(schema, table, pg))
            return false;
        bool first = true;
        for (const auto& [a, b] : split(m_p, m_end))
        {
            m_out.emplace_back();
            translated& t = m_out.back();
            t.ddl = true;
            t.report = first;
            t.table_schema = schema;
            t.table = table;
            first = false;
            m_depth = 0;
            m_select_depth = -1;
            size_t j = a;
            if (word(j, "add"))
            {
                ++j;
                bool unique = false;
                if (word(j, "constraint"))
                    j += word(j + 1, "unique") || word(j + 1, "primary") || word(j + 1, "foreign") ? 1 : 2;
                if (word(j, "unique"))
                {
                    unique = true;
                    ++j;
                    if (word(j, "key") || word(j, "index"))
                        ++j;
                }
                else if (word(j, "key") || word(j, "index"))
                    ++j;
                else if (word(j, "primary") && word(j + 1, "key"))
                {
                    j += 2;
                    if (!kind(j, tk::lparen))
                        return syntax(j);
                    put("ALTER TABLE " + pg + " ADD CONSTRAINT " + quote_name(table + ".PRIMARY") + " PRIMARY KEY", a);
                    if (!index_columns(j, close_of(j)))
                        return false;
                    continue;
                }
                else if (word(j, "fulltext") || word(j, "spatial"))
                    return refuse(j, "FULLTEXT and SPATIAL indexes");
                else if (word(j, "foreign") && word(j + 1, "key"))
                {
                    // ADD [CONSTRAINT [name]] FOREIGN KEY [index] (cols): the session names an unnamed one
                    // <table>_ibfk_<n> and indexes its columns where no key starts with them, as InnoDB does.
                    const bool named = word(a + 1, "constraint") && !word(a + 2, "foreign");
                    std::string name;
                    if (named && !name_of(a + 2, name))
                        return syntax(a + 2);
                    const size_t cols = kind(j + 2, tk::lparen) ? j + 2 : j + 3;
                    if (!kind(cols, tk::lparen))
                        return syntax(cols);
                    std::string index = name;
                    if (index.empty() && cols == j + 3 && !name_of(j + 2, index))
                        return syntax(j + 2);
                    t.fk_columns = key_names(cols);
                    if (index.empty() && !t.fk_columns.empty())
                        index = t.fk_columns[0];
                    t.fk_index = index;
                    t.fk_unnamed = !named;
                    put("ALTER TABLE " + pg + " ADD CONSTRAINT " + (named ? quote_name(name) : std::string("\x03")) +
                            " FOREIGN KEY",
                        a);
                    if (!emit(cols, b))
                        return false;
                    continue;
                }
                else if (word(j, "foreign") || word(j, "check") || word(j - 1, "constraint"))
                {
                    put("ALTER TABLE " + pg + " ADD", a);
                    if (!emit(word(a + 1, "constraint") ? a + 1 : j, b))
                        return false;
                    continue;
                }
                else
                {
                    // ADD [COLUMN] def [FIRST | AFTER c]: a new column comes last.
                    if (word(j, "column"))
                        ++j;
                    if (kind(j, tk::lparen))
                        return refuse(j, "ADD of several columns in parentheses");
                    size_t e = b;
                    if (word(e - 1, "first"))
                        --e;
                    else if (e >= j + 2 && word(e - 2, "after"))
                        e -= 2;
                    column_extra x;
                    std::string def;
                    std::vector<std::string> col_after;
                    if (!column_def(j, e, table, true, def, x, col_after))
                        return false;
                    put("ALTER TABLE " + pg + " ADD COLUMN " + def, a);
                    t.columns.push_back(std::move(x));
                    for (std::string& c : col_after)
                    {
                        if (c[0] == '\x01')
                            c = "ALTER TABLE " + pg + " ADD CONSTRAINT " + quote_name(table + ".PRIMARY") +
                                " PRIMARY KEY (" + c.substr(1) + ")";
                        else if (const size_t at = c.find("%T"); at != std::string::npos)
                            c.replace(at, 2, pg);
                        m_out.emplace_back();
                        m_out.back().sql = std::move(c);
                        m_out.back().report = false;
                        m_out.back().ddl = true;
                    }
                    continue;
                }
                std::string key;
                if (!kind(j, tk::lparen))
                {
                    if (!name_of(j, key))
                        return syntax(j);
                    ++j;
                }
                if (word(j, "using"))
                    j += 2;
                if (!kind(j, tk::lparen))
                    return syntax(j);
                if (key.empty() && !name_of(j + 1, key))
                    return syntax(j + 1);
                put(std::string("CREATE ") + (unique ? "UNIQUE " : "") + "INDEX " + quote_name(table + "." + key) +
                        " ON " + pg,
                    a);
                if (!index_columns(j, close_of(j)))
                    return false;
                continue;
            }
            if (word(j, "drop"))
            {
                ++j;
                if (word(j, "primary") && word(j + 1, "key"))
                {
                    put("ALTER TABLE " + pg + " DROP CONSTRAINT " + quote_name(table + ".PRIMARY"), a);
                    continue;
                }
                if (word(j, "index") || word(j, "key"))
                {
                    std::string key;
                    if (!name_of(j + 1, key))
                        return syntax(j + 1);
                    put("DROP INDEX " + (schema.empty() ? std::string() : quote_name(schema) + ".") +
                            quote_name(table + "." + key),
                        a);
                    continue;
                }
                if (word(j, "foreign") && word(j + 1, "key"))
                {
                    std::string key;
                    if (!name_of(j + 2, key))
                        return syntax(j + 2);
                    put("ALTER TABLE " + pg + " DROP CONSTRAINT " + quote_name(key), a);
                    continue;
                }
                if (word(j, "column"))
                    ++j;
                std::string c;
                if (!name_of(j, c))
                    return syntax(j);
                put("ALTER TABLE " + pg + " DROP COLUMN " + quote_name(c), a);
                continue;
            }
            if (word(j, "modify") || word(j, "change"))
            {
                const bool change = word(j, "change");
                ++j;
                if (word(j, "column"))
                    ++j;
                std::string old;
                if (change)
                {
                    if (!name_of(j, old))
                        return syntax(j);
                    ++j;
                }
                size_t e = b;
                if (word(e - 1, "first"))
                    --e;
                else if (e >= j + 2 && word(e - 2, "after"))
                    e -= 2;
                column_extra x;
                std::string def;
                std::vector<std::string> col_after;
                if (!column_def(j, e, table, true, def, x, col_after))
                    return false;
                if (!change)
                    old = x.name;
                // CHANGE and MODIFY restate the whole column: its type, its NULL and its default.
                std::string ty, sql;
                column_extra y;
                std::string mtype;
                {
                    size_t ts = j + 1, te = ts + 1;
                    if (kind(te, tk::lparen))
                        te = close_of(te);
                    while (word(te, "unsigned") || word(te, "signed") || word(te, "zerofill") || word(te, "precision"))
                        ++te;
                    mtype = std::string(m_t.substr(m_k[ts].off, m_k[te - 1].off + m_k[te - 1].len - m_k[ts].off));
                }
                declared_type(mtype, ty, y, x.ci);
                sql = "ALTER TABLE " + pg;
                const type_domain dom = y.domain;
                if (old != x.name)
                {
                    put(sql + " RENAME COLUMN " + quote_name(old) + " TO " + quote_name(x.name), a);
                    m_out.emplace_back();
                    m_out.back().report = false;
                    m_out.back().ddl = true;
                    m_out.back().table_schema = schema;
                    m_out.back().table = table;
                }
                translated& u = m_out.back();
                if (!dom.name.empty())
                    u.domains.push_back(dom);
                u.sql = sql + " ALTER COLUMN " + quote_name(x.name) + " TYPE " + ty + " USING " + quote_name(x.name) +
                        "::" + ty + ", ALTER COLUMN " + quote_name(x.name) +
                        (def.find(" NOT NULL") != std::string::npos ? " SET NOT NULL" : " DROP NOT NULL");
                u.sql += ", ALTER COLUMN " + quote_name(x.name) +
                         (x.default_sql.empty() ? " DROP DEFAULT" : " SET DEFAULT " + x.default_sql);
                u.sql += ", ALTER COLUMN " + quote_name(x.name) +
                         (x.on_update_sql.empty() ? " DROP ON UPDATE" : " SET ON UPDATE " + x.on_update_sql);
                u.columns.push_back(std::move(x));
                continue;
            }
            if (word(j, "rename"))
            {
                ++j;
                if (word(j, "column"))
                {
                    std::string from, to;
                    if (!name_of(j + 1, from) || !word(j + 2, "to") || !name_of(j + 3, to))
                        return syntax(j);
                    put("ALTER TABLE " + pg + " RENAME COLUMN " + quote_name(from) + " TO " + quote_name(to), a);
                    continue;
                }
                if (word(j, "index") || word(j, "key"))
                {
                    std::string from, to;
                    if (!name_of(j + 1, from) || !word(j + 2, "to") || !name_of(j + 3, to))
                        return syntax(j);
                    put("ALTER INDEX " + (schema.empty() ? std::string() : quote_name(schema) + ".") +
                            quote_name(table + "." + from) + " RENAME TO " + quote_name(table + "." + to),
                        a);
                    continue;
                }
                if (word(j, "to") || word(j, "as"))
                    ++j;
                std::string ns, nt, npg;
                m_p = j;
                if (!table_name(ns, nt, npg))
                    return false;
                put("ALTER TABLE " + pg + " RENAME TO " + quote_name(nt), a);
                continue;
            }
            if (word(j, "alter"))
            {
                put("ALTER TABLE " + pg, a);
                if (!emit(j, b))
                    return false;
                continue;
            }
            if (word(j, "engine") || word(j, "convert") || word(j, "default") || word(j, "character") ||
                word(j, "collate") || word(j, "row_format") || word(j, "comment") || word(j, "auto_increment") ||
                word(j, "charset") || word(j, "algorithm") || word(j, "lock") || word(j, "force"))
            {
                // A table's storage, character set and options: one way to store and every string UTF-8.
                if (word(j, "auto_increment"))
                {
                    size_t v = j + 1;
                    if (op(v, "="))
                        ++v;
                    t.auto_increment = std::strtoull(std::string(v < m_end ? text(v) : "0").c_str(), nullptr, 10);
                }
                t.a = action::set;
                continue;
            }
            return refuse(j, "ALTER TABLE " + std::string(j < m_end ? text(j) : ""));
        }
        return true;
    }

    bool drop_()
    {
        const size_t s = m_p;
        ++m_p;
        translated& t = begin_statement();
        t.ddl = true;
        if (accept("database") || accept("schema"))
        {
            put("DROP SCHEMA", s);
            if (accept("if"))
            {
                if (!accept("exists"))
                    return syntax(m_p);
                put("IF EXISTS");
            }
            std::string n;
            if (!name_of(m_p, n))
                return syntax(m_p);
            put(quote_name(n) + " CASCADE", m_p);
            return true;
        }
        if (accept("index"))
        {
            std::string key;
            if (!name_of(m_p, key))
                return syntax(m_p);
            ++m_p;
            if (!accept("on"))
                return syntax(m_p);
            std::string schema, table, pg;
            if (!table_name(schema, table, pg))
                return false;
            put("DROP INDEX " + (schema.empty() ? std::string() : quote_name(schema) + ".") +
                    quote_name(table + "." + key),
                s);
            return true;
        }
        accept("temporary");
        if (accept("table") || accept("tables") || accept("view"))
        {
            put(std::string("DROP ") + (word(m_p - 1, "view") ? "VIEW" : "TABLE"), s);
            if (accept("if"))
            {
                if (!accept("exists"))
                    return syntax(m_p);
                put("IF EXISTS");
            }
            size_t e = m_end;
            if (word(e - 1, "restrict") || word(e - 1, "cascade"))
                --e;
            if (!m_cx.fk_checks && !word(s + 1, "view") && !word(s + 2, "view"))
            {
                // With foreign_key_checks off a table referenced goes, its foreign keys kept to be made again.
                for (const auto& [a, b] : split(m_p, e))
                {
                    size_t j = a;
                    std::string sch, tb, ignored;
                    const size_t saved = std::exchange(m_p, j);
                    const bool named = table_name(sch, tb, ignored);
                    m_p = saved;
                    if (named)
                        t.drops.emplace_back(sch, tb);
                }
                if (!emit(m_p, e))
                    return false;
                put("CASCADE");
                return true;
            }
            return emit(m_p, e);
        }
        if (accept("user") || accept("role"))
            return refuse(s, "DROP USER (accounts are --users lines)");
        return refuse(s, "this DROP");
    }

    // RENAME TABLE a TO b [, c TO d]
    bool rename_()
    {
        const size_t s = m_p;
        ++m_p;
        if (!accept("table") && !accept("tables"))
            return refuse(s, "this RENAME");
        bool first = true;
        for (const auto& [a, b] : split(m_p, m_end))
        {
            m_out.emplace_back();
            translated& t = m_out.back();
            t.ddl = true;
            t.report = first;
            first = false;
            m_p = a;
            std::string s1, t1, p1, s2, t2, p2;
            if (!table_name(s1, t1, p1) || !accept("to") || !table_name(s2, t2, p2))
                return syntax(m_p);
            if (s2 != s1 && !s2.empty())
                return refuse(a, "RENAME TABLE into another database");
            put("ALTER TABLE " + p1 + " RENAME TO " + quote_name(t2), a);
            (void)b;
        }
        return true;
    }

    std::string_view m_t;
    const dialect_context& m_cx;
    std::vector<translated>& m_out;
    pg::sql_error& m_err;
    std::vector<T> m_k;
    size_t m_p{0}, m_end{0};
    int m_depth{0};
    int m_select_depth{-1};
    bool m_values{false};
    std::string m_alias;
    size_t m_from{0};   // where the range emit is writing began, which XOR's left operand cannot reach past

public:
    static constexpr std::string_view server_version_text = "8.4.0-socketley";
};

}   // namespace

bool declared_base(std::string_view mysql_type, std::string& pg, column_extra& x);

namespace
{

// The type Postgres' own name for `pg` reads as in DESCRIBE, so a MySQL type that reads the same needs no domain.
std::string natural_type(std::string_view pg)
{
    if (pg == "smallint")
        return "smallint";
    if (pg == "integer")
        return "int";
    if (pg == "bigint")
        return "bigint";
    if (pg == "real")
        return "float";
    if (pg == "double precision")
        return "double";
    if (pg.starts_with("numeric"))
        return "decimal" + std::string(pg.substr(7));
    if (pg.starts_with("varchar"))
        return std::string(pg);
    if (pg == "text")
        return "longtext";
    if (pg == "bytea")
        return "longblob";
    if (pg == "jsonb")
        return "json";
    if (pg == "date")
        return "date";
    for (const auto& [p, m] : {std::pair<std::string_view, std::string_view>{"timestamptz", "timestamp"},
                               {"timestamp", "datetime"}, {"time", "time"}})
        if (pg.starts_with(p))
        {
            const std::string_view a = pg.substr(p.size());
            return std::string(m) + (a == "(0)" ? std::string() : std::string(a));
        }
    return std::string(pg);
}

// The CHECK of MySQL's type `t` over `pg`, empty for none.
std::string type_check(std::string_view base, std::string_view args, bool uns)
{
    const auto range = [](const char* lo, const char* hi) {
        return std::string("VALUE BETWEEN ") + lo + " AND " + hi;
    };
    if (base == "tinyint" || base == "bool" || base == "boolean")
        return uns ? range("0", "255") : range("-128", "127");
    if (base == "smallint")
        return uns ? range("0", "65535") : std::string();
    if (base == "mediumint")
        return uns ? range("0", "16777215") : range("-8388608", "8388607");
    if (base == "int" || base == "integer")
        return uns ? range("0", "4294967295") : std::string();
    if (uns)
        return "VALUE >= 0";
    if (base == "year")
        return "VALUE = 0 OR VALUE BETWEEN 1901 AND 2155";
    for (const auto& [n, max] : {std::pair<std::string_view, const char*>{"tinytext", "255"}, {"text", "65535"},
                                 {"mediumtext", "16777215"}, {"tinyblob", "255"}, {"blob", "65535"},
                                 {"mediumblob", "16777215"}})
        if (base == n)
            return std::string("octet_length(VALUE) <= ") + max;
    if ((base == "binary" || base == "varbinary") && args.size() > 2)
        return "octet_length(VALUE) <= " + std::string(args.substr(1, args.size() - 2));
    return {};
}

}   // namespace

bool declared_type(std::string_view mysql_type, std::string& pg, column_extra& x, bool ci)
{
    x.domain = type_domain{};
    if (!declared_base(mysql_type, pg, x))
        return false;
    const bool text = x.ci;
    x.ci = text && ci;
    if (!x.ci && natural_type(pg) == x.type)
        return true;
    // The type and its UNSIGNED as declared, for the domain's CHECK.
    const std::string t = lower(mysql_type);
    const size_t paren = t.find('(');
    const std::string base = t.substr(0, std::min(paren, t.find(' ')));
    std::string args;
    if (paren != std::string::npos)
        args = t.substr(paren, t.find(')', paren) - paren + 1);
    type_domain& d = x.domain;
    d.base = x.ci ? "text_ai_ci" : pg;
    d.name = x.type;
    if (base == "enum")
    {
        const std::string list = x.type.substr(4);
        d.check = "VALUE IN " + list;
    }
    else
        d.check = type_check(base, args, t.find("unsigned") != std::string::npos);
    // A _ci CHAR(n) or VARCHAR(n) holds its length in the CHECK, as varchar(n) did.
    if (x.ci && d.check.empty() && pg.starts_with("varchar("))
        d.check = "char_length(VALUE) <= " + pg.substr(8, pg.size() - 9);
    // A text of a binary collation names its domain apart from the _ci one of the same declaration.
    if (text && !x.ci)
        d.name += " collate bin";
    if (d.name.size() > 63)
    {
        uint64_t h = 1469598103934665603ull;
        for (const char c : d.name)
            h = (h ^ static_cast<unsigned char>(c)) * 1099511628211ull;
        char hex[17];
        for (int i = 15; i >= 0; --i, h >>= 4)
            hex[i] = "0123456789abcdef"[h & 15];
        hex[16] = 0;
        d.name = d.name.substr(0, d.name.find('(')) + "#" + hex;
    }
    pg = "mysql." + quote_name(d.name);
    return true;
}

bool declared_base(std::string_view mysql_type, std::string& pg, column_extra& x)
{
    // The type's word, its (args), and its UNSIGNED.
    std::string t = lower(mysql_type);
    const size_t paren = t.find('(');
    std::string base = t.substr(0, std::min(paren, t.find(' ')));
    std::string args;
    if (paren != std::string::npos)
    {
        const size_t close = t.find(')', paren);
        args = t.substr(paren, close == std::string::npos ? std::string::npos : close - paren + 1);
    }
    const bool uns = t.find("unsigned") != std::string::npos;
    x.ci = false;
    const auto ints = [&](const char* name, const char* pg_signed, const char* pg_unsigned) {
        pg = uns ? pg_unsigned : pg_signed;
        x.type = std::string(name) + (std::string(name) == "tinyint" && args == "(1)" ? "(1)" : "") + (uns ? " unsigned" : "");
        return true;
    };
    if (base == "tinyint")
        return ints("tinyint", "smallint", "smallint");
    if (base == "bool" || base == "boolean")
    {
        pg = "smallint";
        x.type = "tinyint(1)";
        return true;
    }
    if (base == "smallint")
        return ints("smallint", "smallint", "integer");
    if (base == "mediumint")
        return ints("mediumint", "integer", "integer");
    if (base == "int" || base == "integer")
        return ints("int", "integer", "bigint");
    if (base == "bigint")
        return ints("bigint", "bigint", "bigint");
    if (base == "serial")
    {
        pg = "bigint";
        x.type = "bigint unsigned";
        x.auto_increment = true;
        return true;
    }
    if (base == "decimal" || base == "numeric" || base == "dec" || base == "fixed")
    {
        const std::string a = args.empty() ? "(10,0)" : args.find(',') == std::string::npos
                                                           ? args.substr(0, args.size() - 1) + ",0)"
                                                           : args;
        pg = "numeric" + a;
        x.type = "decimal" + a + (uns ? " unsigned" : "");
        return true;
    }
    if (base == "float")
    {
        pg = "real";
        x.type = "float";
        return true;
    }
    if (base == "double" || base == "real")
    {
        pg = "double precision";
        x.type = "double";
        return true;
    }
    if (base == "char" || base == "varchar" || base == "nchar" || base == "nvarchar" || base == "character")
    {
        const bool var = base.find("var") != std::string::npos || t.find("varying") != std::string::npos;
        const std::string a = args.empty() ? "(1)" : args;
        pg = "varchar" + a;
        x.type = std::string(var ? "varchar" : "char") + a;
        x.ci = true;
        return true;
    }
    if (base == "tinytext" || base == "text" || base == "mediumtext" || base == "longtext")
    {
        pg = "text";
        x.type = base;
        x.ci = true;
        return true;
    }
    if (base == "binary" || base == "varbinary" || base == "tinyblob" || base == "blob" || base == "mediumblob" ||
        base == "longblob")
    {
        pg = "bytea";
        x.type = base + ((base == "binary" || base == "varbinary") ? (args.empty() ? "(1)" : args) : "");
        return true;
    }
    if (base == "date")
    {
        pg = "date";
        x.type = "date";
        return true;
    }
    if (base == "datetime" || base == "timestamp" || base == "time")
    {
        const std::string a = args.empty() ? "(0)" : args;
        pg = base == "datetime" ? "timestamp" + a : base == "timestamp" ? "timestamptz" + a : "time" + a;
        x.type = base + (args.empty() ? "" : args);
        return true;
    }
    if (base == "year")
    {
        pg = "smallint";
        x.type = "year";
        return true;
    }
    if (base == "json")
    {
        pg = "jsonb";
        x.type = "json";
        return true;
    }
    if (base == "enum" || base == "set")
    {
        // The values as written, their quotes kept; the column holds their text.
        const size_t open = mysql_type.find('(');
        const size_t close = mysql_type.rfind(')');
        if (open == std::string_view::npos || close == std::string_view::npos)
            return false;
        pg = "text";
        x.type = base + std::string(mysql_type.substr(open, close - open + 1));
        x.ci = true;
        if (base == "set")
            x.type = "set" + std::string(mysql_type.substr(open, close - open + 1));
        return true;
    }
    return false;
}

bool translate(std::string_view text, const dialect_context& cx, std::vector<translated>& out, pg::sql_error& err,
               size_t from)
{
    out.clear();
    translator t(text, cx, out, err);
    return t.run(from);
}

uint32_t source_position(const translated& t, std::string_view mysql_text, uint32_t pg_position)
{
    // The byte of t.sql the character is at, then the last piece that begins at or before it.
    size_t byte = 0;
    for (uint32_t chars = 1; byte < t.sql.size() && chars < pg_position; ++byte)
        chars += (static_cast<unsigned char>(t.sql[byte + 1 < t.sql.size() ? byte + 1 : byte]) & 0xc0) != 0x80;
    uint32_t src = t.map.empty() ? 0 : t.map.front().second;
    for (const auto& [at, from] : t.map)
    {
        if (at > byte)
            break;
        src = from;
    }
    uint32_t chars = 1;
    for (size_t b = 0; b < src && b < mysql_text.size(); ++b)
        chars += (static_cast<unsigned char>(mysql_text[b]) & 0xc0) != 0x80 ? 1 : 0;
    return chars;
}

}   // namespace socketley::sql::my
