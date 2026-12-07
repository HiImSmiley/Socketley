#include "db_plpgsql.h"

#include <algorithm>
#include <cctype>

namespace socketley::sql::db
{

namespace
{

class pl_reader
{
public:
    pl_reader(std::string_view s, db_error& err) : m_s(s), m_err(err) {}

    bool function(pl_block& out)
    {
        skip();
        out.line = line_at(m_i);
        if (!block(out))
            return false;
        skip();
        if (m_i < m_s.size() && m_s[m_i] == ';')
            ++m_i;
        skip();
        return m_i == m_s.size() || syntax();
    }

private:
    std::string_view m_s;
    db_error& m_err;
    size_t m_i{0};

    // The line of the body's text `at` is on, the first being 1, as PL/pgSQL numbers them in CONTEXT.
    uint32_t line_at(size_t at) const
    {
        return 1 + static_cast<uint32_t>(std::count(m_s.begin(), m_s.begin() + static_cast<ptrdiff_t>(at), '\n'));
    }

    bool syntax()
    {
        std::string near(m_s.substr(m_i, 20));
        if (const size_t nl = near.find('\n'); nl != std::string::npos)
            near.resize(nl);
        m_err = db_error{"42601", m_i >= m_s.size() ? std::string("syntax error at end of input")
                                                    : "syntax error at or near \"" + near + "\""};
        return false;
    }
    bool unsupported(const std::string& what)
    {
        m_err = db_error{"0A000", "PL/pgSQL's " + what + " is not supported"};
        m_err.hint = "Functions and DO blocks run DECLARE, assignments, IF, RETURN [NEXT | QUERY], RAISE, ASSERT, "
                     "PERFORM, SELECT ... INTO, CALL, COMMIT, ROLLBACK and SQL statements here.";
        return false;
    }

    static bool ident(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || (c & 0x80) || c == '$'; }

    // Blanks and comments.
    void skip()
    {
        for (;;)
        {
            while (m_i < m_s.size() && std::isspace(static_cast<unsigned char>(m_s[m_i])))
                ++m_i;
            if (m_s.substr(m_i, 2) == "--")
            {
                const size_t nl = m_s.find('\n', m_i);
                m_i = nl == std::string_view::npos ? m_s.size() : nl + 1;
            }
            else if (m_s.substr(m_i, 2) == "/*")
            {
                const size_t end = m_s.find("*/", m_i + 2);
                m_i = end == std::string_view::npos ? m_s.size() : end + 2;
            }
            else
                return;
        }
    }

    // The word at the reading position, lower case; empty for none.
    std::string word(size_t at = SIZE_MAX) const
    {
        std::string w;
        for (size_t j = at == SIZE_MAX ? m_i : at; j < m_s.size() && ident(m_s[j]); ++j)
            w += static_cast<char>(std::tolower(static_cast<unsigned char>(m_s[j])));
        return w;
    }

    bool take(std::string_view w)
    {
        skip();
        if (word() != w)
            return false;
        m_i += w.size();
        return true;
    }

    bool semicolon()
    {
        skip();
        if (m_i >= m_s.size() || m_s[m_i] != ';')
            return syntax();
        ++m_i;
        return true;
    }

    // Past a quoted string, quoted name, dollar-quoted text or comment starting at `j`; false when none starts there.
    bool past_quote(size_t& j) const
    {
        const char c = m_s[j];
        if (c == '\'' || c == '"')
        {
            for (++j; j < m_s.size(); ++j)
                if (m_s[j] == c)
                {
                    if (j + 1 < m_s.size() && m_s[j + 1] == c)
                        ++j;
                    else
                        break;
                }
            ++j;
            return true;
        }
        if (c == '$' && (j == 0 || !ident(m_s[j - 1])))
        {
            size_t k = j + 1;
            while (k < m_s.size() && ident(m_s[k]) && m_s[k] != '$' && !std::isdigit(static_cast<unsigned char>(m_s[k])))
                ++k;
            if (k < m_s.size() && m_s[k] == '$')
            {
                const std::string_view tag = m_s.substr(j, k - j + 1);
                const size_t end = m_s.find(tag, k + 1);
                j = end == std::string_view::npos ? m_s.size() : end + tag.size();
                return true;
            }
            return false;
        }
        if (m_s.substr(j, 2) == "--")
        {
            const size_t nl = m_s.find('\n', j);
            j = nl == std::string_view::npos ? m_s.size() : nl + 1;
            return true;
        }
        if (m_s.substr(j, 2) == "/*")
        {
            const size_t end = m_s.find("*/", j + 2);
            j = end == std::string_view::npos ? m_s.size() : end + 2;
            return true;
        }
        return false;
    }

    // The text up to a `;` (or a `,` with `comma`) outside quotes and parentheses, or with `until` up to that word;
    // the reader past the `;` or the word, left at a `,`.
    bool text(std::string& out, std::string_view until = {}, bool comma = false)
    {
        size_t j = m_i;
        int depth = 0;
        while (j < m_s.size())
        {
            if (past_quote(j))
                continue;
            const char c = m_s[j];
            if (c == '(' || c == '[')
                ++depth;
            else if (c == ')' || c == ']')
                --depth;
            else if (depth == 0 && c == ';' && until.empty())
                break;
            else if (depth == 0 && comma && c == ',')
                break;
            else if (depth == 0 && !until.empty() && ident(c) && (j == 0 || !ident(m_s[j - 1])))
            {
                size_t k = j;
                std::string w;
                while (k < m_s.size() && ident(m_s[k]))
                    w += static_cast<char>(std::tolower(static_cast<unsigned char>(m_s[k++])));
                if (w == until)
                    break;
                j = k;
                continue;
            }
            ++j;
        }
        if (j >= m_s.size())
            return syntax();
        size_t a = m_i, b = j;
        while (a < b && std::isspace(static_cast<unsigned char>(m_s[a])))
            ++a;
        while (b > a && std::isspace(static_cast<unsigned char>(m_s[b - 1])))
            --b;
        out = std::string(m_s.substr(a, b - a));
        m_i = j + (comma && m_s[j] == ',' ? 0 : until.empty() ? 1 : until.size());
        return true;
    }

    // DECLARE's items up to BEGIN.
    bool declarations(std::vector<pl_var>& out)
    {
        for (;;)
        {
            skip();
            const std::string w = word();
            if (w == "begin" || w.empty())
                return !w.empty() || syntax();
            if (w == "declare")
            {
                m_i += 7;
                continue;
            }
            pl_var v;
            v.name = w;
            m_i += w.size();
            if (take("alias"))
                return unsupported("ALIAS");
            if (take("constant"))
                v.constant = true;
            // The type runs to NOT NULL, DEFAULT, := or = or the semicolon.
            skip();
            const size_t from = m_i;
            size_t j = m_i;
            int depth = 0;
            while (j < m_s.size())
            {
                if (past_quote(j))
                    continue;
                const char c = m_s[j];
                if (c == '(')
                    ++depth;
                else if (c == ')')
                    --depth;
                else if (depth == 0 && (c == ';' || c == '=' || (c == ':' && j + 1 < m_s.size() && m_s[j + 1] == '=')))
                    break;
                else if (depth == 0 && ident(c) && !ident(m_s[j - 1]))
                {
                    const std::string ww = word(j);
                    if (ww == "default" || ww == "not" || ww == "collate")
                        break;
                    j += ww.size();
                    continue;
                }
                ++j;
            }
            size_t e = j;
            while (e > from && std::isspace(static_cast<unsigned char>(m_s[e - 1])))
                --e;
            v.type = std::string(m_s.substr(from, e - from));
            m_i = j;
            if (v.type.empty())
                return syntax();
            for (std::string lw = v.type; char& c : lw)
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (take("collate"))
            {
                skip();
                m_i += word().size();
            }
            if (take("not"))
            {
                if (!take("null"))
                    return syntax();
                v.not_null = true;
            }
            skip();
            if (take("default") || m_s.substr(m_i, 2) == ":=" || (m_i < m_s.size() && m_s[m_i] == '='))
            {
                if (m_s.substr(m_i, 2) == ":=")
                    m_i += 2;
                else if (m_i < m_s.size() && m_s[m_i] == '=')
                    ++m_i;
                std::string init;
                if (!text(init))
                    return false;
                v.init = std::move(init);
            }
            else if (!semicolon())
                return false;
            if (v.constant && !v.init)
                return unsupported("CONSTANT without a value");
            out.push_back(std::move(v));
        }
    }

    bool block(pl_block& out)
    {
        skip();
        if (m_s.substr(m_i, 2) == "<<")
            return unsupported("block label");
        if (take("declare") && !declarations(out.vars))
            return false;
        if (!take("begin"))
            return syntax();
        if (!list(out, out.body, {"end", "exception"}))
            return false;
        if (word() == "exception")
            return unsupported("EXCEPTION");
        if (!take("end"))
            return syntax();
        return true;
    }

    // An assignment's target at the reading position: name or record.field, followed by := or =.
    bool assignment_at(std::string& target, size_t& value_at) const
    {
        size_t j = m_i;
        std::string t;
        for (;;)
        {
            if (j < m_s.size() && m_s[j] == '"')
            {
                const size_t end = m_s.find('"', j + 1);
                if (end == std::string_view::npos)
                    return false;
                t.append(m_s.substr(j + 1, end - j - 1));
                j = end + 1;
            }
            else
            {
                const std::string w = word(j);
                if (w.empty())
                    return false;
                t += w;
                j += w.size();
            }
            if (j < m_s.size() && m_s[j] == '.')
            {
                t += '.';
                ++j;
                continue;
            }
            break;
        }
        while (j < m_s.size() && std::isspace(static_cast<unsigned char>(m_s[j])))
            ++j;
        if (m_s.substr(j, 2) == ":=")
            value_at = j + 2;
        else if (j < m_s.size() && m_s[j] == '=' && m_s.substr(j, 2) != "==")
            value_at = j + 1;
        else
            return false;
        target = std::move(t);
        return true;
    }

    // SELECT ... INTO a, b or INSERT/UPDATE/DELETE ... RETURNING ... INTO a: the targets out of the text, as Postgres'
    // read_into_target finds them; false when the statement has no INTO of variables.
    static bool split_into(std::string& sql, std::vector<std::string>& targets, bool& strict)
    {
        std::string first;
        for (size_t j = 0; j < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[j])) || sql[j] == '_'); ++j)
            first += static_cast<char>(std::tolower(static_cast<unsigned char>(sql[j])));
        const bool dml = first == "insert" || first == "update" || first == "delete" || first == "merge";
        bool skipped_insert_into = first != "insert", after_returning = !dml;
        int depth = 0;
        for (size_t j = 0; j < sql.size();)
        {
            const char c = sql[j];
            if (c == '\'' || c == '"')
            {
                for (++j; j < sql.size() && sql[j] != c; ++j)
                {
                }
                ++j;
                continue;
            }
            if (c == '$')
            {
                size_t k = j + 1;
                while (k < sql.size() && (std::isalpha(static_cast<unsigned char>(sql[k])) || sql[k] == '_'))
                    ++k;
                if (k < sql.size() && sql[k] == '$')
                {
                    const std::string tag = sql.substr(j, k - j + 1);
                    const size_t end = sql.find(tag, k + 1);
                    j = end == std::string::npos ? sql.size() : end + tag.size();
                    continue;
                }
            }
            if (c == '(')
                ++depth;
            else if (c == ')')
                --depth;
            if (depth != 0 || !(std::isalpha(static_cast<unsigned char>(c)) || c == '_') ||
                (j > 0 && (std::isalnum(static_cast<unsigned char>(sql[j - 1])) || sql[j - 1] == '_')))
            {
                ++j;
                continue;
            }
            size_t k = j;
            std::string w;
            while (k < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[k])) || sql[k] == '_'))
                w += static_cast<char>(std::tolower(static_cast<unsigned char>(sql[k++])));
            if (w == "returning")
                after_returning = true;
            if (w != "into")
            {
                j = k;
                continue;
            }
            if (!skipped_insert_into)
            {
                skipped_insert_into = true;
                j = k;
                continue;
            }
            if (!after_returning)
            {
                j = k;
                continue;
            }
            // The targets: names, dotted, separated by commas.
            size_t m = k;
            const auto blanks = [&] {
                while (m < sql.size() && std::isspace(static_cast<unsigned char>(sql[m])))
                    ++m;
            };
            const auto name = [&]() -> std::string {
                blanks();
                std::string n;
                for (;;)
                {
                    if (m < sql.size() && sql[m] == '"')
                    {
                        const size_t end = sql.find('"', m + 1);
                        if (end == std::string::npos)
                            return {};
                        n += sql.substr(m + 1, end - m - 1);
                        m = end + 1;
                    }
                    else
                    {
                        size_t s0 = m;
                        while (m < sql.size() && (std::isalnum(static_cast<unsigned char>(sql[m])) || sql[m] == '_'))
                            n += static_cast<char>(std::tolower(static_cast<unsigned char>(sql[m++])));
                        if (m == s0)
                            return {};
                    }
                    if (m < sql.size() && sql[m] == '.')
                    {
                        n += '.';
                        ++m;
                        continue;
                    }
                    return n;
                }
            };
            std::string n = name();
            if (n == "strict")
            {
                strict = true;
                n = name();
            }
            if (n.empty())
                return false;
            targets.push_back(n);
            for (;;)
            {
                blanks();
                if (m >= sql.size() || sql[m] != ',')
                    break;
                const size_t comma = m;
                ++m;
                std::string more = name();
                if (more.empty())
                {
                    m = comma;
                    break;
                }
                targets.push_back(std::move(more));
            }
            sql = sql.substr(0, j) + " " + sql.substr(m);
            return true;
        }
        return false;
    }

    // The text up to a top-level `,` or `;` or the word USING, `stop` saying which (',', ';', 'u'); the reader past it.
    bool item(std::string& out, char& stop)
    {
        skip();
        size_t j = m_i;
        int depth = 0;
        while (j < m_s.size())
        {
            if (past_quote(j))
                continue;
            const char c = m_s[j];
            if (c == '(' || c == '[')
                ++depth;
            else if (c == ')' || c == ']')
                --depth;
            else if (depth == 0 && (c == ',' || c == ';'))
                break;
            else if (depth == 0 && ident(c) && (j == 0 || !ident(m_s[j - 1])))
            {
                const std::string w = word(j);
                if (w == "using")
                    break;
                j += w.size();
                continue;
            }
            ++j;
        }
        if (j >= m_s.size())
            return syntax();
        size_t b = j;
        while (b > m_i && std::isspace(static_cast<unsigned char>(m_s[b - 1])))
            --b;
        out = std::string(m_s.substr(m_i, b - m_i));
        stop = m_s[j] == ',' ? ',' : m_s[j] == ';' ? ';' : 'u';
        m_i = j + (stop == 'u' ? 5 : 1);
        return true;
    }

    bool raise(pl_stmt& st)
    {
        st.k = pl_stmt::kind::raise;
        st.level = "exception";
        skip();
        for (const char* l : {"exception", "warning", "notice", "info", "log", "debug"})
            if (word() == l)
            {
                st.level = l;
                m_i += st.level.size();
                break;
            }
        skip();
        if (m_i < m_s.size() && m_s[m_i] == ';')
            return unsupported("RAISE without arguments outside an exception handler");
        char stop = ';';
        if (m_i < m_s.size() && (m_s[m_i] == '\'' || m_s[m_i] == '$' ||
                                 ((m_s[m_i] == 'E' || m_s[m_i] == 'e') && m_i + 1 < m_s.size() && m_s[m_i + 1] == '\'')))
        {
            std::string f;
            if (!item(f, stop))
                return false;
            st.format = sql_string(f);
            if (!st.format)
                return syntax();
            while (stop == ',')
            {
                std::string a;
                if (!item(a, stop))
                    return false;
                st.args.push_back(std::move(a));
            }
            // Its % count against its arguments.
            size_t n = 0;
            for (size_t i = 0; i < st.format->size(); ++i)
                if ((*st.format)[i] == '%')
                {
                    if (i + 1 < st.format->size() && (*st.format)[i + 1] == '%')
                        ++i;
                    else
                        ++n;
                }
            if (n < st.args.size())
                return fail42601("too many parameters specified for RAISE");
            if (n > st.args.size())
                return fail42601("too few parameters specified for RAISE");
        }
        else if (take("sqlstate"))
        {
            std::string c;
            if (!item(c, stop))
                return false;
            const auto code = sql_string(c);
            if (!code || code->size() != 5)
                return fail42601("invalid SQLSTATE code");
            st.condition = *code;
        }
        else if (word() == "using")
        {
            m_i += 5;
            stop = 'u';
        }
        else if (!word().empty())
        {
            st.condition = word();
            m_i += st.condition.size();
            if (pl_condition_state(st.condition).empty())
            {
                m_err = db_error{"42704", "unrecognized exception condition \"" + st.condition + "\""};
                return false;
            }
            skip();
            if (take("using"))
                stop = 'u';
            else if (!semicolon())
                return false;
        }
        else
            return syntax();
        if (stop == ',')
            return syntax();
        return stop != 'u' || using_options(st);
    }

    bool using_options(pl_stmt& st)
    {
        for (;;)
        {
            skip();
            std::string n = word();
            if (n.empty())
                return syntax();
            m_i += n.size();
            skip();
            if (m_s.substr(m_i, 2) == ":=")
                m_i += 2;
            else if (m_i < m_s.size() && m_s[m_i] == '=')
                ++m_i;
            else
                return syntax();
            std::string v;
            char stop = ';';
            if (!item(v, stop))
                return false;
            static const char* known[] = {"errcode", "message", "detail", "hint", "column", "constraint", "datatype",
                                          "table", "schema"};
            if (std::find(std::begin(known), std::end(known), n) == std::end(known))
                return fail42601("unrecognized RAISE statement option \"" + n + "\"");
            for (const auto& o : st.options)
                if (o.first == n)
                    return fail42601("RAISE option already specified: " + upper(n));
            st.options.emplace_back(n, std::move(v));
            if (stop == ',')
                continue;
            return stop == ';' || syntax();
        }
    }

    bool fail42601(std::string msg)
    {
        m_err = db_error{"42601", std::move(msg)};
        return false;
    }

    static std::string upper(std::string s)
    {
        for (char& c : s)
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        return s;
    }

    // A string literal's value: '...' with '' doubled, E'...' with its escapes, $$...$$; none for anything else.
    static std::optional<std::string> sql_string(std::string_view t)
    {
        if (t.size() >= 2 && t.front() == '\'' && t.back() == '\'')
        {
            std::string v;
            for (size_t i = 1; i + 1 < t.size(); ++i)
            {
                if (t[i] == '\'' && i + 2 < t.size() && t[i + 1] == '\'')
                    ++i;
                v += t[i];
            }
            return v;
        }
        if (t.size() >= 3 && (t[0] == 'E' || t[0] == 'e') && t[1] == '\'' && t.back() == '\'')
        {
            std::string v;
            for (size_t i = 2; i + 1 < t.size(); ++i)
            {
                char c = t[i];
                if (c == '\\' && i + 2 < t.size())
                {
                    const char n = t[++i];
                    c = n == 'n' ? '\n' : n == 't' ? '\t' : n == 'r' ? '\r' : n;
                }
                else if (c == '\'' && i + 2 < t.size() && t[i + 1] == '\'')
                    ++i;
                v += c;
            }
            return v;
        }
        if (t.size() >= 2 && t.front() == '$')
        {
            const size_t open = t.find('$', 1);
            if (open == std::string_view::npos)
                return std::nullopt;
            const std::string_view tag = t.substr(0, open + 1);
            if (t.size() < 2 * tag.size() || t.substr(t.size() - tag.size()) != tag)
                return std::nullopt;
            return std::string(t.substr(tag.size(), t.size() - 2 * tag.size()));
        }
        return std::nullopt;
    }

    bool list(pl_block& blk, std::vector<pl_stmt>& out, std::initializer_list<std::string_view> stops)
    {
        for (;;)
        {
            skip();
            if (m_i >= m_s.size())
                return syntax();
            const uint32_t line = line_at(m_i);
            const std::string w = word();
            for (const std::string_view s : stops)
                if (w == s)
                    return true;
            if (m_s.substr(m_i, 2) == "<<")
                return unsupported("block label");
            if (w == "if")
            {
                m_i += 2;
                pl_stmt st;
                st.k = pl_stmt::kind::if_;
                std::string cond;
                if (!text(cond, "then"))
                    return false;
                st.branches.emplace_back(std::move(cond), std::vector<pl_stmt>{});
                for (;;)
                {
                    if (!list(blk, st.branches.back().second, {"elsif", "elseif", "else", "end"}))
                        return false;
                    const std::string at = word();
                    if (at == "elsif" || at == "elseif")
                    {
                        m_i += at.size();
                        if (!text(cond, "then"))
                            return false;
                        st.branches.emplace_back(std::move(cond), std::vector<pl_stmt>{});
                        continue;
                    }
                    if (at == "else")
                    {
                        m_i += 4;
                        if (!list(blk, st.otherwise, {"end"}))
                            return false;
                    }
                    break;
                }
                if (!take("end") || !take("if") || !semicolon())
                    return syntax();
                st.line = line;
                out.push_back(std::move(st));
                continue;
            }
            if (w == "begin" || w == "declare")
            {
                // A nested block: its declarations join the function's, its steps run in place.
                if (w == "declare")
                {
                    m_i += 7;
                    if (!declarations(blk.vars))
                        return false;
                }
                if (!take("begin"))
                    return syntax();
                if (!list(blk, out, {"end", "exception"}))
                    return false;
                if (word() == "exception")
                    return unsupported("EXCEPTION");
                if (!take("end") || !semicolon())
                    return syntax();
                continue;
            }
            if (w == "null")
            {
                m_i += 4;
                if (!semicolon())
                    return false;
                continue;
            }
            if (w == "return")
            {
                m_i += 6;
                skip();
                pl_stmt st;
                st.k = pl_stmt::kind::return_;
                if (word() == "next" || word() == "query")
                {
                    st.k = word() == "next" ? pl_stmt::kind::return_next : pl_stmt::kind::return_query;
                    m_i += word().size();
                    skip();
                    if (st.k == pl_stmt::kind::return_query && word() == "execute")
                        return unsupported("RETURN QUERY EXECUTE");
                }
                if (!text(st.text))
                    return false;
                st.line = line;
                out.push_back(std::move(st));
                continue;
            }
            if (w == "raise")
            {
                m_i += 5;
                pl_stmt st;
                if (!raise(st))
                    return false;
                st.line = line;
                out.push_back(std::move(st));
                continue;
            }
            if (w == "assert")
            {
                m_i += 6;
                pl_stmt st;
                st.k = pl_stmt::kind::assert_;
                char stop = ';';
                if (!item(st.text, stop) || stop == 'u')
                    return stop == 'u' ? syntax() : false;
                if (stop == ',')
                {
                    std::string msg;
                    if (!item(msg, stop) || stop != ';')
                        return stop != ';' ? syntax() : false;
                    st.args.push_back(std::move(msg));
                }
                st.line = line;
                out.push_back(std::move(st));
                continue;
            }
            if (w == "exception")
                return unsupported("EXCEPTION");
            for (const char* u : {"loop", "for", "foreach", "while", "exit", "continue", "execute", "get", "case",
                                  "open", "fetch", "close", "move"})
                if (w == u)
                    return unsupported(upper(w));
            pl_stmt st;
            std::string target;
            size_t value_at = 0;
            if (w != "select" && w != "insert" && w != "update" && w != "delete" && w != "with" && w != "perform" &&
                assignment_at(target, value_at))
            {
                st.k = pl_stmt::kind::assign;
                st.targets.push_back(std::move(target));
                const size_t from = m_i;
                m_i = value_at;
                skip();
                st.lead = std::string(m_s.substr(from, m_i - from));
                if (!text(st.text))
                    return false;
                if (st.text.empty())
                    return syntax();
                st.line = line;
                out.push_back(std::move(st));
                continue;
            }
            if (!text(st.text))
                return false;
            // PERFORM runs a query for its effects alone.
            if (w == "perform")
            {
                st.k = pl_stmt::kind::perform;
                st.text = "SELECT" + st.text.substr(7);
            }
            else if (split_into(st.text, st.targets, st.strict))
                st.k = pl_stmt::kind::select_into;
            st.line = line;
            out.push_back(std::move(st));
        }
    }
};

}   // namespace

bool parse_plpgsql(std::string_view code, pl_block& out, db_error& err)
{
    pl_reader r(code, err);
    return r.function(out);
}

std::string_view pl_stmt_name(pl_stmt::kind k)
{
    using K = pl_stmt::kind;
    switch (k)
    {
    case K::assign: return "assignment";
    case K::if_: return "IF";
    case K::return_: return "RETURN";
    case K::return_next: return "RETURN NEXT";
    case K::return_query: return "RETURN QUERY";
    case K::raise: return "RAISE";
    case K::assert_: return "ASSERT";
    case K::perform: return "PERFORM";
    case K::sql:
    case K::select_into: break;
    }
    return "SQL statement";
}

void pl_add_context(db_error& e, std::string_view function, uint32_t line, std::string_view what, std::string_view query)
{
    std::string lines;
    // The innermost statement with the error's position is its QUERY; one around it is named in a line.
    if (!query.empty() && e.position && (e.internal_query.empty() || e.internal_query == query))
        e.internal_query = query;
    else if (!query.empty())
        lines = "SQL statement \"" + std::string(query) + "\"\n";
    lines += "PL/pgSQL function " + std::string(function) + " line " + std::to_string(line) + " " +
             (what.starts_with("during") ? "" : "at ") + std::string(what);
    e.context = e.context.empty() ? std::move(lines) : e.context + "\n" + lines;
}

void pl_expr_error(db_error& e, const pl_shown& s)
{
    if (e.position > s.run_at && e.internal_query.empty())
    {
        e.position = e.position - s.run_at + s.text_at;
        e.internal_query = s.text;
        return;
    }
    e.position = 0;
    pl_add_line(e, pl_expr_line(s.kind, s.text));
}

void pl_add_line(db_error& e, std::string line)
{
    e.context = e.context.empty() ? std::move(line) : e.context + "\n" + line;
}

std::string pl_expr_line(std::string_view kind, std::string_view text)
{
    return std::string(kind) + " \"" + std::string(text) + "\"";
}

std::string pl_format(std::string_view format, const std::vector<std::optional<std::string>>& args)
{
    std::string out;
    size_t a = 0;
    for (size_t i = 0; i < format.size(); ++i)
    {
        if (format[i] != '%')
        {
            out += format[i];
            continue;
        }
        if (i + 1 < format.size() && format[i + 1] == '%')
        {
            out += '%';
            ++i;
            continue;
        }
        if (a < args.size())
        {
            out += args[a] ? *args[a] : std::string("<NULL>");
            ++a;
        }
    }
    return out;
}

std::string pl_condition_state(std::string_view name)
{
    static const std::pair<const char*, const char*> known[] = {
        {"raise_exception", "P0001"}, {"no_data_found", "P0002"}, {"too_many_rows", "P0003"},
        {"assert_failure", "P0004"}, {"plpgsql_error", "P0000"}, {"unique_violation", "23505"},
        {"foreign_key_violation", "23503"}, {"not_null_violation", "23502"}, {"check_violation", "23514"},
        {"restrict_violation", "23001"}, {"integrity_constraint_violation", "23000"},
        {"exclusion_violation", "23P01"}, {"division_by_zero", "22012"}, {"invalid_parameter_value", "22023"},
        {"data_exception", "22000"}, {"numeric_value_out_of_range", "22003"},
        {"invalid_text_representation", "22P02"}, {"string_data_right_truncation", "22001"},
        {"null_value_not_allowed", "22004"}, {"invalid_datetime_format", "22007"},
        {"datetime_field_overflow", "22008"}, {"insufficient_privilege", "42501"}, {"undefined_table", "42P01"},
        {"undefined_column", "42703"}, {"undefined_function", "42883"}, {"undefined_object", "42704"},
        {"duplicate_object", "42710"}, {"duplicate_table", "42P07"}, {"syntax_error", "42601"},
        {"feature_not_supported", "0A000"}, {"serialization_failure", "40001"}, {"deadlock_detected", "40P01"},
        {"lock_not_available", "55P03"}, {"object_not_in_prerequisite_state", "55000"},
        {"query_canceled", "57014"}, {"invalid_transaction_state", "25000"},
        {"read_only_sql_transaction", "25006"}, {"internal_error", "XX000"}, {"warning", "01000"},
        {"invalid_authorization_specification", "28000"}, {"program_limit_exceeded", "54000"},
        {"statement_too_complex", "54001"}, {"cardinality_violation", "21000"}, {"case_not_found", "20000"},
        {"invalid_cursor_state", "24000"}, {"in_failed_sql_transaction", "25P02"},
        {"wrong_object_type", "42809"}, {"invalid_column_reference", "42P10"}, {"ambiguous_column", "42702"},
        {"datatype_mismatch", "42804"}, {"invalid_escape_sequence", "22025"},
        {"character_not_in_repertoire", "22021"}, {"object_in_use", "55006"},
    };
    for (const auto& [n, s] : known)
        if (name == n)
            return s;
    return {};
}

}   // namespace socketley::sql::db
