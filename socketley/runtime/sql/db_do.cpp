#include "db_do.h"

#include <cctype>

namespace socketley::sql::db
{

namespace
{

class do_reader
{
public:
    do_reader(std::string_view s, db_error& err) : m_s(s), m_err(err) {}

    bool block(std::vector<do_step>& out)
    {
        skip();
        if (word() == "declare")
            return unsupported("DECLARE");
        if (!take("begin"))
            return syntax();
        if (!list(out, {"end"}) || !take("end"))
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

    bool syntax()
    {
        m_err = db_error{"42601", "syntax error in DO block near \"" + std::string(m_s.substr(m_i, 20)) + "\""};
        return false;
    }
    bool unsupported(const std::string& what)
    {
        m_err = db_error{"0A000", "PL/pgSQL's " + what + " in a DO block is not supported yet"};
        m_err.hint = "DO runs SQL statements, PERFORM, NULL and IF ... THEN ... ELSIF ... ELSE ... END IF here.";
        return false;
    }

    static bool ident(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || (c & 0x80); }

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
    std::string word() const
    {
        std::string w;
        for (size_t j = m_i; j < m_s.size() && ident(m_s[j]); ++j)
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
        if (c == '$')
        {
            size_t k = j + 1;
            while (k < m_s.size() && ident(m_s[k]) && !std::isdigit(static_cast<unsigned char>(m_s[k])))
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

    // The text up to a `;` outside quotes and parentheses, or, with `until`, up to that word; the reader past it.
    bool text(std::string& out, std::string_view until = {})
    {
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
            else if (depth == 0 && until.empty() && c == ';')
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
        out = std::string(m_s.substr(m_i, j - m_i));
        m_i = j + (until.empty() ? 1 : until.size());
        return true;
    }

    bool list(std::vector<do_step>& out, std::initializer_list<std::string_view> stops)
    {
        for (;;)
        {
            skip();
            if (m_i >= m_s.size())
                return syntax();
            const std::string w = word();
            for (const std::string_view s : stops)
                if (w == s)
                    return true;
            if (w == "if")
            {
                m_i += 2;
                do_step st;
                st.k = do_step::kind::if_;
                std::string cond;
                if (!text(cond, "then"))
                    return false;
                st.branches.emplace_back(std::move(cond), std::vector<do_step>{});
                for (;;)
                {
                    if (!list(st.branches.back().second, {"elsif", "elseif", "else", "end"}))
                        return false;
                    const std::string at = word();
                    if (at == "elsif" || at == "elseif")
                    {
                        m_i += at.size();
                        if (!text(cond, "then"))
                            return false;
                        st.branches.emplace_back(std::move(cond), std::vector<do_step>{});
                        continue;
                    }
                    if (at == "else")
                    {
                        m_i += 4;
                        if (!list(st.otherwise, {"end"}))
                            return false;
                    }
                    break;
                }
                if (!take("end") || !take("if"))
                    return syntax();
                skip();
                if (m_i >= m_s.size() || m_s[m_i] != ';')
                    return syntax();
                ++m_i;
                out.push_back(std::move(st));
                continue;
            }
            if (w == "begin")
            {
                // A nested block: its steps run in place.
                m_i += 5;
                if (!list(out, {"end", "exception"}))
                    return false;
                if (word() == "exception")
                    return unsupported("EXCEPTION");
                if (!take("end"))
                    return syntax();
                skip();
                if (m_i >= m_s.size() || m_s[m_i] != ';')
                    return syntax();
                ++m_i;
                continue;
            }
            if (w == "null")
            {
                m_i += 4;
                skip();
                if (m_i >= m_s.size() || m_s[m_i] != ';')
                    return syntax();
                ++m_i;
                continue;
            }
            if (w == "exception")
                return unsupported("EXCEPTION");
            for (const char* u : {"raise", "return", "loop", "for", "foreach", "while", "exit", "continue", "execute",
                                  "get", "case", "declare", "assert", "open", "fetch", "close", "call", "commit",
                                  "rollback"})
                if (w == u)
                {
                    std::string up;
                    for (const char c : w)
                        up += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                    return unsupported(up);
                }
            do_step st;
            if (!text(st.sql))
                return false;
            // PERFORM runs a query for its effects alone.
            if (w == "perform")
                st.sql = "SELECT " + st.sql.substr(7);
            out.push_back(std::move(st));
        }
    }
};

}   // namespace

bool parse_do_block(std::string_view code, std::vector<do_step>& out, db_error& err)
{
    do_reader r(code, err);
    return r.block(out);
}

}   // namespace socketley::sql::db
